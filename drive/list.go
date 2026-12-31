package drive

import (
	"context"
	"fmt"
	"net/url"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

// List returns the active children of a folder node, names decrypted.
// Deleted, draft, and album nodes are skipped. Child lists are never cached:
// Proton's children endpoint pages by cursor and callers expect fresh listings.
func (c *Client) List(ctx context.Context, parent *Node) ([]*Node, error) {
	if parent == nil {
		return nil, fmt.Errorf("%w: list needs a folder node", ErrUnresolvedNode)
	}
	if parent.Type != NodeTypeFolder {
		return nil, fmt.Errorf("%w: node %s is not a folder", ErrNotAFolder, parent.LinkID)
	}
	if parent.kr == nil {
		return nil, fmt.Errorf("%w: folder %s (Resolve a Search result first)", ErrUnresolvedNode, parent.LinkID)
	}
	volumeID, err := c.coreVolumeID(ctx, parent)
	if err != nil {
		return nil, err
	}

	var orderedIDs []string
	seen := map[string]bool{}
	anchor := ""
	for {
		query := url.Values{}
		if anchor != "" {
			query.Set("AnchorID", anchor)
		}
		path := fmt.Sprintf("/drive/v2/volumes/%s/folders/%s/children", volumeID, parent.LinkID)
		if len(query) > 0 {
			path += "?" + query.Encode()
		}
		var resp struct {
			LinkIDs  []string `json:"LinkIDs"`
			AnchorID *string  `json:"AnchorID"`
			More     api.Flag `json:"More"`
		}
		if err := c.api.Get(ctx, path, &resp); err != nil {
			return nil, fmt.Errorf("list children of %s: %w", parent.LinkID, err)
		}
		for _, id := range resp.LinkIDs {
			if id != "" && !seen[id] {
				seen[id] = true
				orderedIDs = append(orderedIDs, id)
			}
		}
		if resp.More == 0 {
			break
		}
		nextAnchor := ""
		if resp.AnchorID != nil {
			nextAnchor = *resp.AnchorID
		}
		if nextAnchor == "" || nextAnchor == anchor {
			return nil, fmt.Errorf("list children of %s: non-advancing pagination anchor %q with More=true", parent.LinkID, nextAnchor)
		}
		anchor = nextAnchor
	}

	byID, err := c.coreFetchLinks(ctx, volumeID, orderedIDs)
	if err != nil {
		return nil, fmt.Errorf("list children of %s: fetch link metadata: %w", parent.LinkID, err)
	}
	out := make([]*Node, 0, len(orderedIDs))
	for _, id := range orderedIDs {
		link := byID[id]
		if link == nil || link.State != 1 {
			continue
		}
		switch link.Type {
		case NodeTypeFolder:
			if link.FolderProperties == nil {
				continue
			}
		case NodeTypeFile:
			if link.FileProperties == nil || link.FileProperties.ActiveRevision.ID == "" {
				continue
			}
		default:
			// Album links (Type 3) and unknown types are not main Drive nodes.
			continue
		}
		node, err := c.nodeFromLink(ctx, parent, link)
		if err != nil {
			return nil, err
		}
		out = append(out, node)
	}
	return out, nil
}

// nodeFromLink decrypts a child link's name and key material using the
// parent's keyring.
func (c *Client) nodeFromLink(ctx context.Context, parent *Node, link *api.Link) (*Node, error) {
	if parent == nil || parent.kr == nil {
		return nil, fmt.Errorf("%w: child link requires an unlocked parent keyring", ErrUnresolvedNode)
	}
	if link == nil {
		return nil, fmt.Errorf("%w: nil link", ErrUnresolvedNode)
	}
	pass, err := parent.kr.DecryptArmored(link.NodePassphrase)
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt node passphrase of %s: %w", ErrCryptoVerification, link.LinkID, err)
	}
	if link.NodePassphraseSignature != "" {
		if !c.verifyPassphraseSig(ctx, pass, []byte(link.NodePassphraseSignature), link.SignatureEmail, parent.kr) {
			return nil, fmt.Errorf("%w: node passphrase signature of %s", ErrCryptoVerification, link.LinkID)
		}
	} else if c.strictSignatures {
		return nil, fmt.Errorf("%w: node passphrase of %s has no signature", ErrCryptoVerification, link.LinkID)
	}
	name, err := c.decryptLinkNameChecked(ctx, parent.kr, link)
	if err != nil {
		return nil, err
	}
	// Folders need their keyring immediately to list their children; files
	// unlock lazily when downloaded or revised, so walking a large tree does
	// not pay an OpenPGP secret-key unlock per file.
	var kr *crypto.Keyring
	if link.Type == NodeTypeFolder {
		kr, err = c.cachedNodeKey(link.LinkID, link.NodeKey, pass)
		if err != nil {
			return nil, fmt.Errorf("%w: unlock node key of %s: %w", ErrCryptoVerification, link.LinkID, err)
		}
	}
	n := &Node{
		ShareID:       parent.ShareID,
		VolumeID:      parent.VolumeID,
		LinkID:        link.LinkID,
		ParentLinkID:  parent.LinkID,
		Name:          name,
		Type:          link.Type,
		Size:          link.Size,
		MIMEType:      link.MIMEType,
		kr:            kr,
		link:          link,
		passphrase:    pass,
		parentKR:      parent.kr,
		parentHashKey: parent.hashKey,
	}
	if link.Type == NodeTypeFile && link.FileProperties != nil {
		n.RevisionID = link.FileProperties.ActiveRevision.ID
		n.RevisionTime = link.FileProperties.ActiveRevision.CreateTime
	}
	if link.Type == NodeTypeFolder && link.FolderProperties != nil && link.FolderProperties.NodeHashKey != "" {
		hashKey, err := kr.DecryptArmored(link.FolderProperties.NodeHashKey)
		if err != nil {
			return nil, fmt.Errorf("%w: decrypt hash key of %s: %w", ErrCryptoVerification, link.LinkID, err)
		}
		n.hashKey = hashKey
	}
	return n, nil
}
