package drive

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/Contraculto/hadron/api"
)

const (
	maxEventPages = 100
	// maxSyncChanges bounds the per-link detail returned by SyncChanges; when
	// exceeded, Truncated is set and callers should treat the change as a full
	// refresh rather than skipping work based on incomplete details.
	maxSyncChanges = 1000
)

// SyncChange is one node-level change observed in a volume event chain.
type SyncChange struct {
	EventType    int
	LinkID       string
	ParentLinkID string
	Trashed      bool
	Shared       bool
}

// SyncResult describes what one volume-events poll observed. Changed is true
// whenever the caller should refresh views; Refresh means the server requested
// a full refresh (its cursor was reset) and Changes may be empty/incomplete.
// Changes holds unique links in first-seen order, capped at maxSyncChanges.
type SyncResult struct {
	Changed    bool
	Refresh    bool
	EventCount int
	Truncated  bool
	Changes    []SyncChange
}

// Sync polls the volume event stream and invalidates cached entity metadata
// when changes are detected, returning whether callers should refresh views
// via List. Local "meta" cache rows (such as client_uid) and event cursors are
// preserved across invalidations. Ordinary incremental changes preserve the
// cached search index until its TTL expires (or a manual BuildSearchIndex).
// A server Refresh or truncated change list purges it along with other
// non-meta entities; a stored empty (reset) cursor purges just the search index. With an entity cache the cursor is persisted
// in the cache; cacheless clients keep a per-volume cursor in memory for this
// Client's lifetime (first Sync establishes the baseline cursor from
// events/latest and returns false).
//
// When the server no longer grants access to volume events (API code 2501 or
// HTTP 404 on events/latest or events/{id}), Sync returns ErrVolumeLost (also
// wrapping the underlying *api.Error) and does not advance the cursor.
//
// Recommended polling cadence matches the official SDK (eventScheduler.ts):
// every 30s in the foreground for the account's own volume, every 10 minutes in
// the background for shared volumes (with ~1s jitter), scheduling the next
// timer only after the previous Sync call has returned.
func (c *Client) Sync(ctx context.Context, volumeID string) (bool, error) {
	res, err := c.SyncChanges(ctx, volumeID)
	return res.Changed, err
}

// SyncChanges polls the volume event stream like Sync but returns the changed
// links and counts so callers can refresh only affected views instead of
// walking everything. On an error the returned SyncResult is zero: the cursor
// was not advanced, so the next poll replays the same events.
func (c *Client) SyncChanges(ctx context.Context, volumeID string) (SyncResult, error) {
	if c.cache == nil || c.userID == "" {
		return c.syncCacheless(ctx, volumeID)
	}
	return c.syncCached(ctx, volumeID)
}

func isVolumeEventNotFound(err error) bool {
	var apiErr *api.Error
	if errors.As(err, &apiErr) {
		return apiErr.Code == 2501 || apiErr.HTTPStatus == http.StatusNotFound
	}
	return api.Is(err, api.ErrNotFound)
}

func volumeEventFetchError(op string, err error) error {
	if isVolumeEventNotFound(err) {
		return fmt.Errorf("%w: %s: %w", ErrVolumeLost, op, err)
	}
	return fmt.Errorf("%s: %w", op, err)
}

func (c *Client) syncCacheless(ctx context.Context, volumeID string) (SyncResult, error) {
	c.eventMemMu.Lock()
	defer c.eventMemMu.Unlock()
	if c.eventMemCursors == nil {
		c.eventMemCursors = make(map[string]string)
	}
	cursor := c.eventMemCursors[volumeID]
	if cursor == "" {
		var latest api.VolumeEventLatest
		if err := c.api.Get(ctx, "/drive/volumes/"+volumeID+"/events/latest", &latest); err != nil {
			return SyncResult{}, volumeEventFetchError("get latest volume event", err)
		}
		c.eventMemCursors[volumeID] = latest.EventID
		return SyncResult{}, nil
	}

	res, next, err := c.pollVolumeEventChain(ctx, volumeID, cursor)
	if err != nil {
		return SyncResult{}, err
	}
	c.eventMemCursors[volumeID] = next
	return res, nil
}

func (c *Client) syncCached(ctx context.Context, volumeID string) (SyncResult, error) {
	var latest api.VolumeEventLatest
	if err := c.api.Get(ctx, "/drive/volumes/"+volumeID+"/events/latest", &latest); err != nil {
		return SyncResult{}, volumeEventFetchError("get latest volume event", err)
	}

	cursor, ok, err := c.cache.GetEventCursor(c.userID, volumeID)
	if err != nil {
		return SyncResult{}, fmt.Errorf("get event cursor: %w", err)
	}
	if !ok {
		return SyncResult{}, c.cache.SetEventCursor(c.userID, volumeID, latest.EventID)
	}
	if cursor == "" {
		// An explicitly reset empty cursor skips events from now to latest;
		// drop the cached search index ("meta" and other rows stay).
		if err := c.cache.PurgeEntitiesByKind(c.userID, searchIndexKind); err != nil {
			return SyncResult{}, fmt.Errorf("purge search index on cursor reset: %w", err)
		}
		return SyncResult{}, c.cache.SetEventCursor(c.userID, volumeID, latest.EventID)
	}
	if cursor == latest.EventID {
		return SyncResult{}, nil
	}

	res, next, err := c.pollVolumeEventChain(ctx, volumeID, cursor)
	if err != nil {
		return SyncResult{}, err
	}
	// Incremental events keep search-index rows so Search does not re-walk the
	// tree on every change; callers using SyncChanges to resolve nodes do so
	// before acting on them. Refresh or Truncated invalidates them too. Never
	// purge "meta" rows such as client_uid. Persist cursor at the end.
	if res.Changed {
		exclude := []string{"meta", searchIndexKind}
		if res.Refresh || res.Truncated {
			exclude = []string{"meta"}
		}
		if err := c.cache.PurgeEntitiesExceptKinds(c.userID, exclude...); err != nil {
			return SyncResult{}, fmt.Errorf("purge entities: %w", err)
		}
	}
	return res, c.cache.SetEventCursor(c.userID, volumeID, next)
}

// pollVolumeEventChain pages /events/{cursor} following Proton's
// volumeEventManager rules: Refresh>0 breaks immediately (changed=true, cursor
// = response EventID), an empty Events list with an advanced EventID fast-forwards
// and breaks, and More=true requires a strictly advancing EventID and caps at
// maxEventPages. On error the cursor is not advanced by callers.
func (c *Client) pollVolumeEventChain(ctx context.Context, volumeID, cursor string) (SyncResult, string, error) {
	var res SyncResult
	seen := map[string]int{}
	for page := 0; ; page++ {
		var resp api.VolumeEventsResponse
		path := "/drive/v2/volumes/" + volumeID + "/events/" + cursor
		if err := c.api.Get(ctx, path, &resp); err != nil {
			return SyncResult{}, cursor, volumeEventFetchError("get volume events", err)
		}
		if resp.EventID == "" {
			return SyncResult{}, cursor, fmt.Errorf("get volume events from %s: response has empty EventID", cursor)
		}
		if resp.Refresh > 0 {
			res.Changed = true
			res.Refresh = true
			return res, resp.EventID, nil
		}
		if resp.More != 0 && resp.EventID == cursor {
			return SyncResult{}, cursor, fmt.Errorf("get volume events: cursor %q did not advance (More=%d)", cursor, resp.More)
		}
		if len(resp.Events) == 0 && resp.EventID != cursor {
			// FastForward: inactive volume advanced its latest event ID with no
			// node events to report; update cursor and stop paging.
			return res, resp.EventID, nil
		}
		if len(resp.Events) > 0 {
			res.Changed = true
			for _, ev := range resp.Events {
				res.EventCount++
				ch := SyncChange{
					EventType:    ev.EventType,
					LinkID:       ev.Link.LinkID,
					ParentLinkID: ev.Link.ParentLinkID,
					Trashed:      ev.Link.IsTrashed,
					Shared:       ev.Link.IsShared,
				}
				if ch.LinkID == "" {
					continue
				}
				if idx, ok := seen[ch.LinkID]; ok {
					res.Changes[idx] = ch
					continue
				}
				if len(res.Changes) >= maxSyncChanges {
					res.Truncated = true
					continue
				}
				seen[ch.LinkID] = len(res.Changes)
				res.Changes = append(res.Changes, ch)
			}
		}
		cursor = resp.EventID
		if resp.More == 0 {
			return res, cursor, nil
		}
		if page+1 >= maxEventPages {
			return SyncResult{}, cursor, fmt.Errorf("get volume events: exceeded %d pages without finishing", maxEventPages)
		}
	}
}
