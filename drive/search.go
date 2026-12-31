package drive

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Contraculto/hadron/crypto"
)

// Search limits.
const (
	// SearchMaxResults caps how many matches Search returns.
	SearchMaxResults = 200
	// SearchMaxFolders caps how many folders are listed during an index build,
	// so a huge drive cannot turn one query into thousands of requests.
	SearchMaxFolders = 500
)

// searchIndexKind is the entity-cache kind under which the tree index is stored.
const searchIndexKind = "search-index"

// SearchIndexEntry is one node in the searchable tree index.
type SearchIndexEntry struct {
	Rel    string `json:"rel"` // slash-separated path relative to the search root
	LinkID string `json:"link_id"`
	Name   string `json:"name"`
	Type   int    `json:"type"`
	Size   int64  `json:"size"`
}

// Search walks the tree under root breadth-first and returns the nodes whose
// name contains query, case-insensitively.
//
// Proton exposes no server-side search endpoint, so this is a client-side
// traversal. A cold index build walks the whole tree (bounded by
// SearchMaxFolders) and can be expensive on large drives. When a cache is
// configured a complete tree index is persisted (encrypted, like every other
// cached entity) and reused until its TTL expires, or until Sync observes a
// server Refresh or a truncated event set. Ordinary incremental Sync events do
// not purge it, so results can be slightly stale between TTL or Refresh:
// Resolve and verify nodes before acting on them. Call BuildSearchIndex to
// force a fresh walk.
//
// The returned nodes are lightweight — IDs, names, and sizes only, no key
// material. Pass one through Resolve before using it with List, Download, or
// any other operation that touches content; the unresolved node fails those
// calls with ErrUnresolvedNode.
func (c *Client) Search(ctx context.Context, root *Node, query string) ([]*Node, error) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, nil
	}
	if root == nil || root.Type != NodeTypeFolder {
		return nil, fmt.Errorf("%w: search needs a folder root", ErrNotAFolder)
	}

	index, err := c.searchIndex(ctx, root)
	if err != nil {
		return nil, err
	}
	matches := make([]*Node, 0, 8)
	for _, e := range index {
		if !strings.Contains(strings.ToLower(e.Name), q) {
			continue
		}
		matches = append(matches, &Node{
			ShareID:  root.ShareID,
			VolumeID: root.VolumeID,
			LinkID:   e.LinkID,
			Name:     e.Name,
			Type:     e.Type,
			Size:     e.Size,
		})
		if len(matches) >= SearchMaxResults {
			break
		}
	}
	return matches, nil
}

// BuildSearchIndex walks the tree under root and returns a fresh index,
// storing it in the cache when one is configured. Every call performs a live
// tree walk (up to SearchMaxFolders folders). A walk truncated at
// SearchMaxFolders is returned to the caller but never persisted as complete.
func (c *Client) BuildSearchIndex(ctx context.Context, root *Node) ([]SearchIndexEntry, error) {
	if root == nil || root.Type != NodeTypeFolder {
		return nil, fmt.Errorf("%w: search needs a folder root", ErrNotAFolder)
	}
	index, truncated, err := c.walkTree(ctx, root)
	if err != nil {
		return nil, err
	}
	if !truncated {
		c.storeSearchIndex(root, index)
	}
	return index, nil
}

// Resolve returns n with its key material unlocked, ready for List, Download,
// and the other node operations. It is how a lightweight Search result becomes
// a full node: the link record is fetched by ID and the parent chain is
// unlocked up to root, whose keyring anchors the decryption — the same walk
// TrashList uses for trashed parents. A node that is already resolved is
// returned unchanged.
func (c *Client) Resolve(ctx context.Context, root, n *Node) (*Node, error) {
	if n == nil {
		return nil, fmt.Errorf("%w: resolve needs a node", ErrUnresolvedNode)
	}
	if n.LinkID == "" {
		return nil, fmt.Errorf("%w: resolve needs a node with a link ID", ErrUnresolvedNode)
	}
	if n.link != nil && (n.Type != NodeTypeFolder || n.kr != nil) {
		return n, nil
	}
	if root == nil || root.kr == nil {
		return nil, fmt.Errorf("%w: resolve needs a resolved root", ErrUnresolvedNode)
	}
	if n.LinkID == root.LinkID {
		return root, nil
	}
	shareID := n.ShareID
	if shareID == "" {
		shareID = root.ShareID
	}
	volumeID := n.VolumeID
	if volumeID == "" {
		volumeID = root.VolumeID
	}
	if volumeID == "" {
		var err error
		volumeID, err = c.coreVolumeID(ctx, root)
		if err != nil {
			return nil, err
		}
	}
	link, err := c.getLink(ctx, volumeID, n.LinkID)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: fetch link: %w", n.LinkID, err)
	}

	// Unlock the parent chain top-down, anchored at root's keyring.
	type unlocked struct {
		kr   *crypto.Keyring
		hash []byte // node hash key (folders only)
	}
	keys := map[string]*unlocked{root.LinkID: {kr: root.kr, hash: root.hashKey}}
	var unlock func(id string, depth int) (*unlocked, error)
	unlock = func(id string, depth int) (*unlocked, error) {
		if k, ok := keys[id]; ok {
			return k, nil
		}
		if id == "" {
			return nil, fmt.Errorf("%w: node %s is not under root %s", ErrUnresolvedNode, n.LinkID, root.LinkID)
		}
		if depth > 32 {
			return nil, fmt.Errorf("%w: parent chain of node %s is deeper than 32 (or cyclic)", ErrUnresolvedNode, n.LinkID)
		}
		l, err := c.getLink(ctx, volumeID, id)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: fetch parent %s: %w", n.LinkID, id, err)
		}
		parent, err := unlock(l.ParentLinkID, depth+1)
		if err != nil {
			return nil, err
		}
		pass, err := parent.kr.DecryptArmored(l.NodePassphrase)
		if err != nil {
			return nil, fmt.Errorf("%w: decrypt passphrase of %s: %w", ErrCryptoVerification, id, err)
		}
		if l.NodePassphraseSignature != "" {
			if !c.verifyPassphraseSig(ctx, pass, []byte(l.NodePassphraseSignature), l.SignatureEmail, parent.kr) {
				return nil, fmt.Errorf("%w: passphrase signature of %s", ErrCryptoVerification, id)
			}
		} else if c.strictSignatures {
			return nil, fmt.Errorf("%w: passphrase of %s has no signature", ErrCryptoVerification, id)
		}
		kr, err := crypto.UnlockNodeKey(l.NodeKey, pass)
		if err != nil {
			return nil, fmt.Errorf("%w: unlock key of %s: %w", ErrCryptoVerification, id, err)
		}
		k := &unlocked{kr: kr}
		if l.Type == NodeTypeFolder && l.FolderProperties != nil && l.FolderProperties.NodeHashKey != "" {
			hk, err := kr.DecryptArmored(l.FolderProperties.NodeHashKey)
			if err != nil {
				return nil, fmt.Errorf("%w: decrypt hash key of %s: %w", ErrCryptoVerification, id, err)
			}
			k.hash = hk
		}
		keys[id] = k
		return k, nil
	}
	parent, err := unlock(link.ParentLinkID, 0)
	if err != nil {
		return nil, err
	}
	parentNode := &Node{
		ShareID:  shareID,
		VolumeID: volumeID,
		LinkID:   link.ParentLinkID,
		Type:     NodeTypeFolder,
		kr:       parent.kr,
		hashKey:  parent.hash,
	}
	return c.nodeFromLink(ctx, parentNode, link)
}

// searchIndex returns the cached tree index for root, building it on a miss.
func (c *Client) searchIndex(ctx context.Context, root *Node) ([]SearchIndexEntry, error) {
	if c.cache != nil && c.userID != "" {
		if data, ok, err := c.cache.GetEntity(c.userID, searchIndexKind, root.LinkID, time.Now()); err == nil && ok {
			var index []SearchIndexEntry
			if json.Unmarshal(data, &index) == nil {
				return index, nil
			}
			// A corrupt entry is a cache miss: rebuild below.
		}
	}
	index, truncated, err := c.walkTree(ctx, root)
	if err != nil {
		return nil, err
	}
	if !truncated {
		c.storeSearchIndex(root, index)
	}
	return index, nil
}

// storeSearchIndex persists the index when caching is enabled. Failures are not
// fatal: search works without a cache, the index is only an optimisation.
func (c *Client) storeSearchIndex(root *Node, index []SearchIndexEntry) {
	if c.cache == nil || c.userID == "" {
		return
	}
	data, err := json.Marshal(index)
	if err != nil {
		return
	}
	_ = c.cache.SetEntity(c.userID, searchIndexKind, root.LinkID, data, c.entityTTL)
}

// walkTree lists the tree under root breadth-first, bounded by SearchMaxFolders.
// The boolean result reports whether traversal stopped before visiting every
// queued folder because of SearchMaxFolders.
func (c *Client) walkTree(ctx context.Context, root *Node) ([]SearchIndexEntry, bool, error) {
	var out []SearchIndexEntry
	queue := []struct {
		node *Node
		rel  string
	}{{root, ""}}
	folders := 0
	for len(queue) > 0 {
		if err := ctx.Err(); err != nil {
			return out, false, err
		}
		if folders >= SearchMaxFolders {
			return out, true, nil
		}
		cur := queue[0]
		queue = queue[1:]
		folders++

		kids, err := c.List(ctx, cur.node)
		if err != nil {
			return out, false, err
		}
		for _, k := range kids {
			rel := k.Name
			if cur.rel != "" {
				rel = cur.rel + "/" + k.Name
			}
			out = append(out, SearchIndexEntry{
				Rel: rel, LinkID: k.LinkID, Name: k.Name, Type: k.Type, Size: k.Size,
			})
			if k.Type == NodeTypeFolder {
				queue = append(queue, struct {
					node *Node
					rel  string
				}{k, rel})
			}
		}
	}
	return out, false, nil
}
