package drive

import (
	"context"
	"fmt"

	"github.com/Contraculto/hadron/api"
)

// Usage is a volume's storage accounting, as reported by the server.
type Usage struct {
	Used int64 // bytes in use
	Max  int64 // bytes allowed; 0 when the server does not report a limit
}

// Known reports whether the server reported a limit, which is what makes the
// numbers worth showing.
func (u Usage) Known() bool { return u.Max > 0 }

// Free returns the remaining space, never negative.
func (u Usage) Free() int64 {
	if u.Max <= u.Used {
		return 0
	}
	return u.Max - u.Used
}

// Usage fetches the storage usage of the volume that n belongs to via the
// non-deprecated GET /drive/volumes/{id} route used by Proton's clients. The
// maximum quota comes from the account user's MaxSpace (GET /core/v4/users),
// falling back to the volume's MaxSpace only when the account value is missing
// or non-positive (volume MaxSpace is deprecated and can be null). UsedSpace
// remains the volume's own byte count. The decode stays tolerant of missing
// fields, returning Max 0 when no limit is reported.
func (c *Client) Usage(ctx context.Context, n *Node) (Usage, error) {
	if n == nil || n.VolumeID == "" {
		return Usage{}, fmt.Errorf("%w: node has no volume id", ErrNotFound)
	}
	var resp struct {
		Volume api.Volume
	}
	if err := c.api.Get(ctx, "/drive/volumes/"+n.VolumeID, &resp); err != nil {
		return Usage{}, fmt.Errorf("get volume usage: %w", err)
	}
	maxSpace := int64(0)
	if resp.Volume.MaxSpace > 0 {
		maxSpace = resp.Volume.MaxSpace
	}
	var userResp struct {
		User struct {
			MaxSpace int64 `json:"MaxSpace"`
		} `json:"User"`
	}
	if err := c.api.Get(ctx, "/core/v4/users", &userResp); err == nil && userResp.User.MaxSpace > 0 {
		maxSpace = userResp.User.MaxSpace
	}
	return Usage{Used: resp.Volume.UsedSpace, Max: maxSpace}, nil
}
