package drive

import (
	"context"
	"fmt"

	"github.com/Contraculto/hadron/api"
)

// BatchItemError reports a per-link failure inside a batch endpoint that
// returned top-level success.
type BatchItemError struct {
	LinkID  string
	Code    int
	Message string
}

func (e *BatchItemError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("drive: link %s failed with code %d: %s", e.LinkID, e.Code, e.Message)
	}
	return fmt.Sprintf("drive: link %s failed with code %d", e.LinkID, e.Code)
}

func batchCodeOK(code int) bool {
	return code == 1000 || code == 1001 || code == 1002
}

// Trash moves a file or folder node to the Drive trash, checking per-link
// result codes so a partial failure is returned as an error.
func (c *Client) Trash(ctx context.Context, node *Node) error {
	if node == nil {
		return fmt.Errorf("%w: trash needs a node", ErrUnresolvedNode)
	}
	var out struct {
		Responses []struct {
			LinkID   string
			Response struct {
				Code  int
				Error string
			}
		}
	}
	path := fmt.Sprintf("/drive/v2/volumes/%s/trash_multiple", node.VolumeID)
	if err := c.api.Post(ctx, path, api.TrashLinksReq{LinkIDs: []string{node.LinkID}}, &out); err != nil {
		return fmt.Errorf("trash %s: %w", node.LinkID, err)
	}
	if len(out.Responses) == 0 {
		return nil
	}
	found := false
	for _, r := range out.Responses {
		linkID := r.LinkID
		if linkID == "" {
			linkID = node.LinkID
		}
		if r.LinkID == "" || r.LinkID == node.LinkID {
			found = true
		}
		if !batchCodeOK(r.Response.Code) || r.Response.Error != "" {
			return &BatchItemError{LinkID: linkID, Code: r.Response.Code, Message: r.Response.Error}
		}
	}
	if !found {
		return fmt.Errorf("trash %s: response did not include the requested link", node.LinkID)
	}
	return nil
}

// Delete moves the node to trash and then permanently removes it from trash;
// irreversible.
func (c *Client) Delete(ctx context.Context, node *Node) error {
	if node == nil {
		return fmt.Errorf("%w: delete needs a node", ErrUnresolvedNode)
	}
	if err := c.Trash(ctx, node); err != nil {
		return err
	}
	results, err := c.DeletePermanently(ctx, node.VolumeID, node.LinkID)
	if err != nil {
		return fmt.Errorf("delete %s: %w", node.LinkID, err)
	}
	for _, r := range results {
		if r.Err != nil {
			return fmt.Errorf("delete %s: %w", r.LinkID, r.Err)
		}
	}
	return nil
}
