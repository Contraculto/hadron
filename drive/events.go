package drive

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/Contraculto/hadron/api"
)

const maxEventPages = 100

// Sync polls the volume event stream and invalidates cached entity metadata
// when changes are detected, returning whether callers should refresh views
// via List. Local "meta" cache rows (such as client_uid) and event cursors are
// preserved across invalidations. With an entity cache the cursor is persisted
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

func (c *Client) syncCacheless(ctx context.Context, volumeID string) (bool, error) {
	c.eventMemMu.Lock()
	defer c.eventMemMu.Unlock()
	if c.eventMemCursors == nil {
		c.eventMemCursors = make(map[string]string)
	}
	cursor := c.eventMemCursors[volumeID]
	if cursor == "" {
		var latest api.VolumeEventLatest
		if err := c.api.Get(ctx, "/drive/volumes/"+volumeID+"/events/latest", &latest); err != nil {
			return false, volumeEventFetchError("get latest volume event", err)
		}
		c.eventMemCursors[volumeID] = latest.EventID
		return false, nil
	}

	changed, next, err := c.pollVolumeEventChain(ctx, volumeID, cursor)
	if err != nil {
		return changed, err
	}
	c.eventMemCursors[volumeID] = next
	return changed, nil
}

func (c *Client) syncCached(ctx context.Context, volumeID string) (bool, error) {
	var latest api.VolumeEventLatest
	if err := c.api.Get(ctx, "/drive/volumes/"+volumeID+"/events/latest", &latest); err != nil {
		return false, volumeEventFetchError("get latest volume event", err)
	}

	cursor, ok, err := c.cache.GetEventCursor(c.userID, volumeID)
	if err != nil {
		return false, fmt.Errorf("get event cursor: %w", err)
	}
	if !ok {
		return false, c.cache.SetEventCursor(c.userID, volumeID, latest.EventID)
	}
	if cursor == latest.EventID {
		return false, nil
	}

	changed, next, err := c.pollVolumeEventChain(ctx, volumeID, cursor)
	if err != nil {
		return changed, err
	}
	// Invalidate non-meta entities once per Sync call (never purging "meta"
	// rows such as client_uid). Persist cursor even on fast-forward-only polls.
	if changed {
		if err := c.cache.PurgeEntitiesExceptKinds(c.userID, "meta"); err != nil {
			return false, fmt.Errorf("purge entities: %w", err)
		}
	}
	return changed, c.cache.SetEventCursor(c.userID, volumeID, next)
}

// pollVolumeEventChain pages /events/{cursor} following Proton's
// volumeEventManager rules: Refresh>0 breaks immediately (changed=true, cursor
// = response EventID), an empty Events list with an advanced EventID fast-forwards
// and breaks, and More=true requires a strictly advancing EventID and caps at
// maxEventPages. On error the cursor is not advanced by callers.
func (c *Client) pollVolumeEventChain(ctx context.Context, volumeID, cursor string) (bool, string, error) {
	changed := false
	for page := 0; ; page++ {
		var resp api.VolumeEventsResponse
		path := "/drive/v2/volumes/" + volumeID + "/events/" + cursor
		if err := c.api.Get(ctx, path, &resp); err != nil {
			return changed, cursor, volumeEventFetchError("get volume events", err)
		}
		if resp.EventID == "" {
			return changed, cursor, fmt.Errorf("get volume events from %s: response has empty EventID", cursor)
		}
		if resp.Refresh > 0 {
			return true, resp.EventID, nil
		}
		if resp.More != 0 && resp.EventID == cursor {
			return changed, cursor, fmt.Errorf("get volume events: cursor %q did not advance (More=%d)", cursor, resp.More)
		}
		if len(resp.Events) == 0 && resp.EventID != cursor {
			// FastForward: inactive volume advanced its latest event ID with no
			// node events to report; update cursor and stop paging.
			return changed, resp.EventID, nil
		}
		if len(resp.Events) > 0 {
			changed = true
		}
		cursor = resp.EventID
		if resp.More == 0 {
			return changed, cursor, nil
		}
		if page+1 >= maxEventPages {
			return changed, cursor, fmt.Errorf("get volume events: exceeded %d pages without finishing", maxEventPages)
		}
	}
}
