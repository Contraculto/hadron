package drive

import (
	"context"
	"fmt"
	"time"

	"github.com/Contraculto/hadron/api"
)

var restorePollInterval = time.Second

// Revision states reported by Proton. Revisions only returns active (1) and
// obsolete (2) revisions; draft (0) and deleted (3) entries are omitted.
const (
	RevisionDraft    = 0
	RevisionActive   = 1
	RevisionObsolete = 2
	RevisionDeleted  = 3
)

// RevisionInfo is one entry in a file's version history.
type RevisionInfo struct {
	ID                string
	Size              int64 // stored (encrypted) bytes
	CreateTime        int64 // unix seconds
	State             int   // RevisionActive or RevisionObsolete
	Current           bool  // marks the revision the file currently serves
	ManifestSignature string
	SignatureEmail    string
	XAttr             string
	ChecksumVerified  bool
}

// Revisions returns a file's version history via the v2 volume route, keeping
// only active and obsolete revisions in the order the server returned them.
func (c *Client) Revisions(ctx context.Context, f *Node) ([]RevisionInfo, error) {
	if f == nil || f.Type != NodeTypeFile {
		return nil, fmt.Errorf("%w: revisions need a file", ErrNotAFile)
	}
	volumeID, err := c.coreVolumeID(ctx, f)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Revisions []struct {
			ID                string `json:"ID"`
			Size              int64  `json:"Size"`
			CreateTime        int64  `json:"CreateTime"`
			State             int    `json:"State"`
			ManifestSignature string `json:"ManifestSignature"`
			SignatureEmail    string `json:"SignatureEmail"`
			XAttr             string `json:"XAttr"`
			ChecksumVerified  bool   `json:"ChecksumVerified"`
		} `json:"Revisions"`
	}
	path := fmt.Sprintf("/drive/v2/volumes/%s/files/%s/revisions", volumeID, f.LinkID)
	if err := c.api.Get(ctx, path, &resp); err != nil {
		return nil, fmt.Errorf("list revisions of %s: %w", f.LinkID, err)
	}
	activeID := ""
	if f.link != nil && f.link.FileProperties != nil {
		activeID = f.link.FileProperties.ActiveRevision.ID
	}
	out := make([]RevisionInfo, 0, len(resp.Revisions))
	for _, r := range resp.Revisions {
		if r.State != RevisionActive && r.State != RevisionObsolete {
			continue
		}
		current := r.State == RevisionActive
		if activeID != "" && r.ID == activeID {
			current = true
		}
		out = append(out, RevisionInfo{
			ID:                r.ID,
			Size:              r.Size,
			CreateTime:        r.CreateTime,
			State:             r.State,
			Current:           current,
			ManifestSignature: r.ManifestSignature,
			SignatureEmail:    r.SignatureEmail,
			XAttr:             r.XAttr,
			ChecksumVerified:  r.ChecksumVerified,
		})
	}
	return out, nil
}

// RestoreRevision makes an obsolete revision the file's current content again.
// The revision must be obsolete: Proton refuses to "restore" the active one.
// Proton's restore job is asynchronous (202 Code 1002) and creates a NEW active
// revision holding the restored content, so the active revision ID after restore
// differs from both the pre-restore active ID and revisionID. RestoreRevision
// polls link metadata until ActiveRevision.ID changes from the pre-restore active
// ID before updating f, so an immediate Download reads the restored content. The
// wait is bounded by WithRestoreTimeout (default DefaultRestoreTimeout, 30s) and ctx.
func (c *Client) RestoreRevision(ctx context.Context, f *Node, revisionID string) error {
	if f == nil || f.Type != NodeTypeFile {
		return fmt.Errorf("%w: revisions need a file", ErrNotAFile)
	}
	if revisionID == "" {
		return fmt.Errorf("restore revision: empty revision ID")
	}
	volumeID, err := c.coreVolumeID(ctx, f)
	if err != nil {
		return err
	}

	preActiveID := f.RevisionID
	if f.link != nil && f.link.FileProperties != nil && f.link.FileProperties.ActiveRevision.ID != "" {
		preActiveID = f.link.FileProperties.ActiveRevision.ID
	}
	if pre, preErr := c.getLink(ctx, volumeID, f.LinkID); preErr == nil && pre != nil &&
		pre.FileProperties != nil && pre.FileProperties.ActiveRevision.ID != "" {
		preActiveID = pre.FileProperties.ActiveRevision.ID
	}

	path := fmt.Sprintf("/drive/v2/volumes/%s/files/%s/revisions/%s/restore",
		volumeID, f.LinkID, revisionID)
	// Restore requires a JSON object body: an empty (no-body) POST returns 202
	// Code 1002 on Proton but never runs the restore job (live-verified).
	if err := c.api.Post(ctx, path, map[string]any{}, nil); err != nil {
		return fmt.Errorf("restore revision %s of %s: %w", revisionID, f.LinkID, err)
	}

	timeout := c.restoreTimeout
	pollCtx := ctx
	cancel := func() {}
	if timeout > 0 {
		pollCtx, cancel = context.WithTimeout(ctx, timeout)
	}
	defer cancel()

	apply := func(link *api.Link) {
		f.link = link
		f.RevisionID = link.FileProperties.ActiveRevision.ID
		f.RevisionTime = link.FileProperties.ActiveRevision.CreateTime
		f.Size = link.Size
		if link.MIMEType != "" {
			f.MIMEType = link.MIMEType
		}
	}

	var lastLink *api.Link
	var lastErr error
	lastSeen := ""
waitLoop:
	for {
		refreshed, getErr := c.getLink(pollCtx, volumeID, f.LinkID)
		if getErr == nil && refreshed != nil {
			lastLink = refreshed
			if refreshed.FileProperties != nil {
				lastSeen = refreshed.FileProperties.ActiveRevision.ID
				if lastSeen != "" && (preActiveID == "" || lastSeen != preActiveID) {
					apply(refreshed)
					return nil
				}
			}
			lastErr = nil
		} else {
			lastErr = getErr
		}
		if timeout < 0 {
			break waitLoop
		}
		timer := time.NewTimer(restorePollInterval)
		select {
		case <-pollCtx.Done():
			timer.Stop()
			break waitLoop
		case <-timer.C:
		}
	}
	if lastLink != nil && lastLink.FileProperties != nil && lastLink.FileProperties.ActiveRevision.ID != "" {
		apply(lastLink)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("restore revision %s of %s: context ended waiting for active revision: %w",
			revisionID, f.LinkID, ctx.Err())
	}
	if lastSeen == "" && lastErr == nil {
		return fmt.Errorf("restore revision %s of %s: no active revision reported (target %s): %w: %w",
			revisionID, f.LinkID, revisionID, ErrNoActiveRevision, context.DeadlineExceeded)
	}
	return fmt.Errorf("restore revision %s of %s: active revision still %q (target %s, last fetch err %v): %w",
		revisionID, f.LinkID, lastSeen, revisionID, lastErr, context.DeadlineExceeded)
}
