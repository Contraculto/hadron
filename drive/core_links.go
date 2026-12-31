package drive

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Contraculto/hadron/api"
)

const coreLinkBatchSize = 100

// corePostLinksBatch fetches one batch of at most 100 link metadata records via
// POST /drive/v2/volumes/{volumeID}/links and decodes the v2 sibling envelope.
func (c *Client) corePostLinksBatch(ctx context.Context, volumeID string, ids []string) (map[string]*api.Link, error) {
	out := make(map[string]*api.Link, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	if len(ids) > coreLinkBatchSize {
		return nil, fmt.Errorf("links batch of %d exceeds maximum %d", len(ids), coreLinkBatchSize)
	}
	var resp struct {
		Links []json.RawMessage `json:"Links"`
	}
	body := struct {
		LinkIDs []string `json:"LinkIDs"`
	}{LinkIDs: ids}
	if err := c.api.Post(ctx, fmt.Sprintf("/drive/v2/volumes/%s/links", volumeID), body, &resp); err != nil {
		return nil, err
	}
	for _, raw := range resp.Links {
		l := decodeBatchLink(raw)
		if l == nil || l.LinkID == "" {
			continue
		}
		if _, exists := out[l.LinkID]; !exists {
			out[l.LinkID] = l
		}
	}
	return out, nil
}

// coreFetchLinks fetches metadata for ids in batches of 100, returning links
// keyed by LinkID. Link IDs omitted by the server are simply absent from the map.
func (c *Client) coreFetchLinks(ctx context.Context, volumeID string, ids []string) (map[string]*api.Link, error) {
	out := make(map[string]*api.Link, len(ids))
	for start := 0; start < len(ids); start += coreLinkBatchSize {
		end := start + coreLinkBatchSize
		if end > len(ids) {
			end = len(ids)
		}
		batch, err := c.corePostLinksBatch(ctx, volumeID, ids[start:end])
		if err != nil {
			return nil, err
		}
		for id, l := range batch {
			out[id] = l
		}
	}
	return out, nil
}

// coreVolumeID returns the node's volume ID, falling back to cached or fetched
// share metadata only when a hand-built node omitted VolumeID.
func (c *Client) coreVolumeID(ctx context.Context, n *Node) (string, error) {
	if n == nil {
		return "", fmt.Errorf("%w: node is nil", ErrUnresolvedNode)
	}
	if n.VolumeID != "" {
		return n.VolumeID, nil
	}
	if c.cache != nil && c.userID != "" && n.ShareID != "" {
		data, ok, err := c.cache.GetEntity(c.userID, "share", n.ShareID, time.Now())
		if err == nil && ok {
			var s api.Share
			if json.Unmarshal(data, &s) == nil && s.VolumeID != "" {
				return s.VolumeID, nil
			}
		}
	}
	if n.ShareID != "" && c.api != nil {
		var s api.Share
		if err := c.api.Get(ctx, "/drive/shares/"+n.ShareID, &s); err == nil && s.VolumeID != "" {
			return s.VolumeID, nil
		}
	}
	return "", fmt.Errorf("%w: node %s has no volume ID", ErrUnresolvedNode, n.LinkID)
}
