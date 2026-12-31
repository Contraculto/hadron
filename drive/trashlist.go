package drive

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

// TrashEntry is one item in the Drive trash.
type TrashEntry struct {
	LinkID       string
	ParentLinkID string
	VolumeID     string
	Name         string // decrypted; empty when the parent key is unavailable
	Type         int
	Size         int64
	MIMEType     string
	// NameKnown is false when the entry's parent chain could not be resolved
	// (its parent was purged), so Name is empty and only the ID is usable.
	NameKnown bool
}

// TrashList returns the contents of the Drive trash for the volume that root
// belongs to.
//
// Proton exposes the trash as bare link IDs, so each entry is fetched and its
// name decrypted through its parent chain; a trashed child's name is encrypted
// to a trashed parent's key. Entries whose chain cannot be resolved are
// returned with NameKnown false rather than failing the whole listing.
func (c *Client) TrashList(ctx context.Context, root *Node) ([]TrashEntry, error) {
	if root == nil {
		return nil, fmt.Errorf("%w: trash list needs a root node", ErrUnresolvedNode)
	}
	if root.kr == nil {
		return nil, fmt.Errorf("%w: root %s (Resolve a Search result first)", ErrUnresolvedNode, root.LinkID)
	}
	volumeID, err := c.coreVolumeID(ctx, root)
	if err != nil {
		return nil, err
	}
	ids, err := c.trashIDs(ctx, volumeID)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, nil
	}

	links, err := c.fetchTrashLinks(ctx, volumeID, ids)
	if err != nil {
		return nil, err
	}

	// Resolve keyrings top-down: an entry's name and passphrase are encrypted
	// to its parent's key, which may itself be a trashed entry. Resolve uses
	// the same walk to unlock Search results against a live root.
	type unlocked struct {
		kr   *crypto.Keyring
		hash []byte // node hash key (folders only)
	}
	keys := map[string]*unlocked{root.LinkID: {kr: root.kr, hash: root.hashKey}}

	// Parents of trashed entries are often still active; fetch those on
	// demand so their children's names can be decrypted.
	fetched := map[string]*api.Link{}
	get := func(id string) *api.Link {
		if l, ok := links[id]; ok {
			return l
		}
		if l, ok := fetched[id]; ok {
			return l
		}
		l, err := c.getLink(ctx, volumeID, id)
		if err != nil {
			return nil
		}
		fetched[id] = l
		return l
	}

	var unlock func(id string, depth int) *unlocked
	unlock = func(id string, depth int) *unlocked {
		if k, ok := keys[id]; ok {
			return k
		}
		if depth > 32 {
			return nil
		}
		link := get(id)
		if link == nil {
			return nil
		}
		parent := unlock(link.ParentLinkID, depth+1)
		if parent == nil {
			return nil
		}
		pass, err := parent.kr.DecryptArmored(link.NodePassphrase)
		if err != nil {
			return nil
		}
		kr, err := crypto.UnlockNodeKey(link.NodeKey, pass)
		if err != nil {
			return nil
		}
		k := &unlocked{kr: kr}
		if link.Type == NodeTypeFolder && link.FolderProperties != nil && link.FolderProperties.NodeHashKey != "" {
			if hk, err := kr.DecryptArmored(link.FolderProperties.NodeHashKey); err == nil {
				k.hash = hk
			}
		}
		keys[id] = k
		return k
	}

	// Resolve parent keyrings sequentially first (populating keys cache), then
	// decrypt names concurrently so large trash folders don't serialize every
	// OpenPGP decryption on one core.
	out := make([]TrashEntry, len(ids))
	parents := make([]*crypto.Keyring, len(ids))
	for i, id := range ids {
		link := links[id]
		if link == nil {
			continue
		}
		out[i] = TrashEntry{
			LinkID:       link.LinkID,
			ParentLinkID: link.ParentLinkID,
			VolumeID:     volumeID,
			Type:         link.Type,
			Size:         link.Size,
			MIMEType:     link.MIMEType,
		}
		if parent := unlock(link.ParentLinkID, 0); parent != nil {
			parents[i] = parent.kr
		}
	}
	workers := 8
	if len(ids) < workers {
		workers = len(ids)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				link := links[ids[i]]
				kr := parents[i]
				if link == nil || kr == nil {
					continue
				}
				if name, err := kr.DecryptArmored(link.Name); err == nil {
					out[i].Name = string(name)
					out[i].NameKnown = true
				}
			}
		}()
	}
	for i := range ids {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return out, nil
}

// trashIDs pages through the volume's trash listing.
func (c *Client) trashIDs(ctx context.Context, volumeID string) ([]string, error) {
	var ids []string
	seen := map[string]bool{}
	for page := 0; ; page++ {
		var resp struct {
			TrashedLinkIDs []string
		}
		path := fmt.Sprintf("/drive/v2/volumes/%s/trash?Page=%d&PageSize=150", volumeID, page)
		if err := c.api.Get(ctx, path, &resp); err != nil {
			return nil, fmt.Errorf("list trash: %w", err)
		}
		fresh := 0
		for _, id := range resp.TrashedLinkIDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
			fresh++
		}
		if fresh == 0 {
			break
		}
	}
	return ids, nil
}

// getLink fetches one raw link record by ID via a batch-of-1 v2 links POST.
func (c *Client) getLink(ctx context.Context, volumeID, linkID string) (*api.Link, error) {
	if volumeID == "" || linkID == "" {
		return nil, fmt.Errorf("fetch link: empty volume or link ID")
	}
	links, err := c.corePostLinksBatch(ctx, volumeID, []string{linkID})
	if err != nil {
		return nil, err
	}
	link := links[linkID]
	if link == nil {
		return nil, fmt.Errorf("%w: link %s not returned by links batch", api.ErrNotFound, linkID)
	}
	return link, nil
}

// RestoreResult reports the outcome of restoring one link.
type RestoreResult struct {
	LinkID string
	Err    error
}

// Restore moves trashed links back to their original parent. Per-link failures
// are returned in the results rather than aborting the batch; a transport-level
// failure returns an error.
func (c *Client) Restore(ctx context.Context, volumeID string, linkIDs ...string) ([]RestoreResult, error) {
	if len(linkIDs) == 0 {
		return nil, nil
	}
	var resp struct {
		Responses []struct {
			LinkID   string
			Response struct {
				Code  int
				Error string
			}
		}
	}
	path := fmt.Sprintf("/drive/v2/volumes/%s/trash/restore_multiple", volumeID)
	body := map[string]any{"LinkIDs": linkIDs}
	if err := c.api.Put(ctx, path, body, &resp); err != nil {
		return nil, fmt.Errorf("restore links: %w", err)
	}
	results := make([]RestoreResult, 0, len(resp.Responses))
	for _, r := range resp.Responses {
		res := RestoreResult{LinkID: r.LinkID}
		if !batchCodeOK(r.Response.Code) || r.Response.Error != "" {
			msg := r.Response.Error
			if msg == "" {
				msg = fmt.Sprintf("restore failed with code %d", r.Response.Code)
			}
			res.Err = fmt.Errorf("%s", msg)
		}
		results = append(results, res)
	}
	return results, nil
}

// DeletePermanently removes trashed links for good. Per-link failures are
// returned in the results.
func (c *Client) DeletePermanently(ctx context.Context, volumeID string, linkIDs ...string) ([]RestoreResult, error) {
	if len(linkIDs) == 0 {
		return nil, nil
	}
	var resp struct {
		Responses []struct {
			LinkID   string
			Response struct {
				Code  int
				Error string
			}
		}
	}
	path := fmt.Sprintf("/drive/v2/volumes/%s/trash/delete_multiple", volumeID)
	body := map[string]any{"LinkIDs": linkIDs}
	if err := c.api.Post(ctx, path, body, &resp); err != nil {
		return nil, fmt.Errorf("delete permanently: %w", err)
	}
	results := make([]RestoreResult, 0, len(resp.Responses))
	for _, r := range resp.Responses {
		res := RestoreResult{LinkID: r.LinkID}
		if !batchCodeOK(r.Response.Code) || r.Response.Error != "" {
			msg := r.Response.Error
			if msg == "" {
				msg = fmt.Sprintf("delete failed with code %d", r.Response.Code)
			}
			res.Err = fmt.Errorf("%s", msg)
		}
		results = append(results, res)
	}
	return results, nil
}

// EmptyTrash permanently removes everything in the volume's trash. It is
// irreversible.
func (c *Client) EmptyTrash(ctx context.Context, volumeID string) error {
	path := fmt.Sprintf("/drive/volumes/%s/trash", volumeID)
	if err := c.api.Delete(ctx, path); err != nil {
		return fmt.Errorf("empty trash: %w", err)
	}
	return nil
}

const trashLinkBatchSize = 100

// fetchTrashLinks loads trashed link records in batches of up to 100 via the
// volume links endpoint and falls back to batch-of-1 link POSTs for any ID the
// batch endpoint omits or fails on. Only requested IDs are accepted.
func (c *Client) fetchTrashLinks(ctx context.Context, volumeID string, ids []string) (map[string]*api.Link, error) {
	out := make(map[string]*api.Link, len(ids))
	for start := 0; start < len(ids); start += trashLinkBatchSize {
		end := start + trashLinkBatchSize
		if end > len(ids) {
			end = len(ids)
		}
		batch := ids[start:end]
		wanted := make(map[string]bool, len(batch))
		for _, id := range batch {
			wanted[id] = true
		}
		fetched, err := c.corePostLinksBatch(ctx, volumeID, batch)
		if err == nil {
			for id, l := range fetched {
				if wanted[id] {
					if _, exists := out[id]; !exists {
						out[id] = l
					}
				}
			}
		}
		for _, id := range batch {
			if _, ok := out[id]; ok {
				continue
			}
			link, getErr := c.getLink(ctx, volumeID, id)
			if getErr != nil {
				return nil, fmt.Errorf("fetch trashed link %s: %w", id, getErr)
			}
			out[id] = link
		}
	}
	return out, nil
}

// decodeBatchLink maps one item from POST /drive/v2/volumes/{v}/links. Each item
// carries the LinkDto nested under "Link" plus sibling "File"/"Folder" objects;
// a legacy or flat Link payload is also accepted for tolerance in trash listings.
func decodeBatchLink(raw json.RawMessage) *api.Link {
	if len(raw) == 0 {
		return nil
	}
	var env struct {
		Link json.RawMessage `json:"Link"`
		File *struct {
			ActiveRevision *struct {
				RevisionID        string `json:"RevisionID"`
				EncryptedSize     int64  `json:"EncryptedSize"`
				Size              int64  `json:"Size"`
				CreateTime        int64  `json:"CreateTime"`
				ManifestSignature string `json:"ManifestSignature"`
				State             int    `json:"State"`
				SignatureEmail    string `json:"SignatureEmail"`
				XAttr             string `json:"XAttr"`
				ChecksumVerified  bool   `json:"ChecksumVerified"`
			} `json:"ActiveRevision"`
			TotalEncryptedSize        int64  `json:"TotalEncryptedSize"`
			ContentKeyPacket          string `json:"ContentKeyPacket"`
			ContentKeyPacketSignature string `json:"ContentKeyPacketSignature"`
			MediaType                 string `json:"MediaType"`
		} `json:"File"`
		Folder *struct {
			NodeHashKey string `json:"NodeHashKey"`
			XAttr       string `json:"XAttr"`
		} `json:"Folder"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil
	}

	var l api.Link
	if len(env.Link) > 0 && string(env.Link) != "null" {
		if err := json.Unmarshal(env.Link, &l); err != nil || l.LinkID == "" {
			return nil
		}
	} else if err := json.Unmarshal(raw, &l); err != nil || l.LinkID == "" {
		return nil
	}
	if l.NameHash == "" && l.Hash != "" {
		l.NameHash = l.Hash
	}

	if l.Type == NodeTypeFolder {
		if env.Folder != nil {
			l.FolderProperties = &api.FolderProperties{
				NodeHashKey: env.Folder.NodeHashKey,
				XAttr:       env.Folder.XAttr,
			}
		}
	} else {
		l.FolderProperties = nil
	}

	if l.Type == NodeTypeFile {
		if env.File != nil {
			fp := &api.FileProperties{
				ContentKeyPacket:          env.File.ContentKeyPacket,
				ContentKeyPacketSignature: env.File.ContentKeyPacketSignature,
			}
			if ar := env.File.ActiveRevision; ar != nil {
				size := ar.EncryptedSize
				if size == 0 {
					size = ar.Size
				}
				state := ar.State
				if state == 0 {
					state = RevisionActive
				}
				fp.ActiveRevision = api.RevisionMetadata{
					ID:                ar.RevisionID,
					Size:              size,
					CreateTime:        ar.CreateTime,
					ManifestSignature: ar.ManifestSignature,
					State:             state,
					SignatureEmail:    ar.SignatureEmail,
					XAttr:             ar.XAttr,
					ChecksumVerified:  ar.ChecksumVerified,
				}
			}
			l.FileProperties = fp
			l.Size = env.File.TotalEncryptedSize
			l.MIMEType = env.File.MediaType
		}
	} else {
		l.FileProperties = nil
	}
	return &l
}
