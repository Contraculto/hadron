package drive

import (
	"context"
	"errors"
	"fmt"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

func linkMutationError(op, linkID string, err error) error {
	var apiErr *api.Error
	if errors.As(err, &apiErr) {
		switch apiErr.Code {
		case 2000:
			return fmt.Errorf("%s %s: %w: %w", op, linkID, ErrNodeOutOfSync, err)
		case 2500:
			return fmt.Errorf("%s %s: %w: %w", op, linkID, ErrNameConflict, err)
		}
	}
	return fmt.Errorf("%s %s: %w", op, linkID, err)
}

// moveLinkMutationError maps Move errors without turning code 2000
// (INVALID_REQUIREMENTS / 422) into ErrNodeOutOfSync. Code 2500 is a name
// conflict (ErrNameConflict).
func moveLinkMutationError(linkID string, err error) error {
	var apiErr *api.Error
	if errors.As(err, &apiErr) && apiErr.Code == 2500 {
		return fmt.Errorf("move %s: %w: %w", linkID, ErrNameConflict, err)
	}
	return fmt.Errorf("move %s: %w", linkID, err)
}

// Rename gives a file or folder a new name. Proton's rename contract reuses
// the link's existing name session key, re-encrypts to the parent keyring with
// a fresh signature from our address key, and updates the link hash. The node
// is updated in place and returned.
func (c *Client) Rename(ctx context.Context, n *Node, newName string) (*Node, error) {
	if n == nil {
		return nil, fmt.Errorf("%w: rename needs a node", ErrUnresolvedNode)
	}
	if err := validateNodeName(newName); err != nil {
		return nil, err
	}
	if n.parentKR == nil {
		return nil, fmt.Errorf("%w: node %s has no parent keyring (node not from List/Root?)", ErrCryptoVerification, n.LinkID)
	}
	if n.link == nil || n.link.Name == "" {
		return nil, fmt.Errorf("%w: node %s has no encrypted name link record (node not from List/Root?)", ErrCryptoVerification, n.LinkID)
	}
	addrKR := c.signingKeyring()
	if addrKR == nil {
		return nil, fmt.Errorf("%w: no signing address keyring", ErrCryptoVerification)
	}
	nameSk, err := n.parentKR.SessionKeyFromArmored(n.link.Name)
	if err != nil {
		return nil, fmt.Errorf("%w: extract name session key of %s: %w", ErrCryptoVerification, n.LinkID, err)
	}
	nameMsg, err := nameSk.EncryptArmoredSignedReuse([]byte(newName), n.parentKR, addrKR)
	if err != nil {
		return nil, fmt.Errorf("re-encrypt new name: %w", err)
	}
	origHash := n.link.Hash
	if origHash == "" {
		origHash = crypto.NameHash(n.Name, n.parentHashKey)
	}
	req := api.RenameLinkReq{
		Name:               nameMsg,
		Hash:               crypto.NameHash(newName, n.parentHashKey),
		OriginalHash:       origHash,
		NameSignatureEmail: c.addrEmail,
	}
	path := fmt.Sprintf("/drive/v2/volumes/%s/links/%s/rename", n.VolumeID, n.LinkID)
	if err := c.api.Put(ctx, path, req, nil); err != nil {
		return nil, linkMutationError("rename", n.LinkID, err)
	}
	n.Name = newName
	n.link.Name = nameMsg
	n.link.Hash = req.Hash
	return n, nil
}

const maxMoveParentDepth = 256

// ValidateMoveTarget reports with ErrMoveCycle when moving folder n into
// newParent would place it inside itself or one of its descendants, without
// making any write calls. Moving a non-folder file can never create a cycle.
// For folder moves other than self, newParent's ancestor chain is walked via
// link metadata up to maxMoveParentDepth links; cyclic parent metadata is
// rejected as ErrMoveCycle and metadata fetch failures are returned so a move
// never proceeds blind. Moving a node into its current parent is allowed (it
// keeps the existing Move behavior).
func (c *Client) ValidateMoveTarget(ctx context.Context, n, newParent *Node) error {
	if n == nil {
		return fmt.Errorf("%w: move needs a node", ErrUnresolvedNode)
	}
	if newParent == nil || newParent.Type != NodeTypeFolder {
		return fmt.Errorf("%w: move target is not a folder", ErrNotAFolder)
	}
	if n.LinkID == "" {
		return fmt.Errorf("%w: move node has no link ID", ErrUnresolvedNode)
	}
	if newParent.LinkID == n.LinkID || (newParent.link != nil && newParent.link.LinkID == n.LinkID) {
		return fmt.Errorf("%w: node %s into itself", ErrMoveCycle, n.LinkID)
	}
	if n.Type != NodeTypeFolder {
		return nil
	}
	curID := newParent.ParentLinkID
	if curID == "" && newParent.link != nil {
		curID = newParent.link.ParentLinkID
	}
	if curID == "" {
		return nil // target is at the top of the volume
	}
	volumeID := newParent.VolumeID
	if volumeID == "" {
		volumeID = n.VolumeID
	}
	seen := map[string]bool{newParent.LinkID: true}
	for depth := 0; curID != ""; depth++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if curID == n.LinkID {
			return fmt.Errorf("%w: target %s is inside folder %s", ErrMoveCycle, newParent.LinkID, n.LinkID)
		}
		if seen[curID] {
			return fmt.Errorf("%w: parent chain loops at %s", ErrMoveCycle, curID)
		}
		if depth >= maxMoveParentDepth {
			return fmt.Errorf("%w: parent chain deeper than %d", ErrMoveCycle, maxMoveParentDepth)
		}
		seen[curID] = true
		link, err := c.getLink(ctx, volumeID, curID)
		if err != nil {
			return fmt.Errorf("validate move target parent %s: %w", curID, err)
		}
		if link.LinkID == n.LinkID {
			return fmt.Errorf("%w: target %s has ancestor %s", ErrMoveCycle, newParent.LinkID, n.LinkID)
		}
		curID = link.ParentLinkID
	}
	return nil
}

// Move re-parents a user-owned file or folder via the non-deprecated batch
// route PUT /drive/volumes/{volumeID}/links/move-multiple. Both the Name and
// NodePassphrase reuse their original session keys (required by Proton because
// shares pointing to the link use the same session keys): Name is re-encrypted
// with the existing name session key to the new parent and signed inline by our
// address key, and NodePassphrase re-wraps the PKESK to the new parent while
// keeping the original SEIPD data packet unchanged.
func (c *Client) Move(ctx context.Context, n, newParent *Node) (*Node, error) {
	if n == nil {
		return nil, fmt.Errorf("%w: move needs a node", ErrUnresolvedNode)
	}
	if newParent == nil || newParent.Type != NodeTypeFolder {
		return nil, fmt.Errorf("%w: move target is not a folder", ErrNotAFolder)
	}
	if newParent.kr == nil {
		return nil, fmt.Errorf("%w: target folder %s has no keyring", ErrUnresolvedNode, newParent.LinkID)
	}
	if len(newParent.hashKey) == 0 {
		return nil, fmt.Errorf("%w: target %s has no hash key", ErrNoHashKey, newParent.LinkID)
	}
	if n.parentKR == nil {
		return nil, fmt.Errorf("%w: node %s has no parent keyring (node not from List/Root?)", ErrCryptoVerification, n.LinkID)
	}
	volumeID := newParent.VolumeID
	if volumeID == "" {
		volumeID = n.VolumeID
	}
	if volumeID == "" {
		return nil, fmt.Errorf("%w: move needs a volume ID", ErrUnresolvedNode)
	}
	if n.link == nil || n.link.NodePassphrase == "" || n.link.Name == "" {
		return nil, fmt.Errorf("%w: node %s lacks encrypted name/passphrase link record (node not from List/Root?)", ErrCryptoVerification, n.LinkID)
	}
	addrKR := c.signingKeyring()
	if addrKR == nil {
		return nil, fmt.Errorf("%w: no signing address keyring", ErrCryptoVerification)
	}
	if err := c.ValidateMoveTarget(ctx, n, newParent); err != nil {
		return nil, err
	}

	nameSk, err := n.parentKR.SessionKeyFromArmored(n.link.Name)
	if err != nil {
		return nil, fmt.Errorf("%w: extract name session key of %s: %w", ErrCryptoVerification, n.LinkID, err)
	}
	nameMsg, err := nameSk.EncryptArmoredSignedReuse([]byte(n.Name), newParent.kr, addrKR)
	if err != nil {
		return nil, fmt.Errorf("encrypt moved name: %w", err)
	}
	passMsg, err := n.parentKR.RewrapArmoredData(n.link.NodePassphrase, newParent.kr)
	if err != nil {
		return nil, fmt.Errorf("re-wrap node passphrase: %w", err)
	}

	origHash := n.link.Hash
	if origHash == "" {
		origHash = crypto.NameHash(n.Name, n.parentHashKey)
	}
	newHash := crypto.NameHash(n.Name, newParent.hashKey)

	// Mirrors C# MoveMultipleLinksRequest / MoveMultipleLinksItem and TS
	// MoveLinkBatchRequestDto. SignatureEmail and NodePassphraseSignature are
	// omitted (null in C# WhenWritingNull) for user-owned links; ContentHash is
	// explicit null per the v1 OpenAPI MoveLinkBatchRequestDto schema.
	type moveItem struct {
		LinkID         string
		Name           string
		NodePassphrase string
		Hash           string
		OriginalHash   string
		ContentHash    *string
	}
	req := struct {
		ParentLinkID       string
		Links              []moveItem
		NameSignatureEmail string
		SignatureEmail     *string `json:",omitempty"`
	}{
		ParentLinkID: newParent.LinkID,
		Links: []moveItem{{
			LinkID:         n.LinkID,
			Name:           nameMsg,
			NodePassphrase: passMsg,
			Hash:           newHash,
			OriginalHash:   origHash,
			ContentHash:    nil,
		}},
		NameSignatureEmail: c.addrEmail,
		SignatureEmail:     nil,
	}

	type batchResp struct {
		LinkID   string
		Response struct {
			Code  int
			Error string
		}
	}
	var out struct {
		Code      int
		Responses []batchResp
	}
	path := fmt.Sprintf("/drive/volumes/%s/links/move-multiple", volumeID)
	if err := c.api.Put(ctx, path, req, &out); err != nil {
		return nil, moveLinkMutationError(n.LinkID, err)
	}
	if len(out.Responses) > 0 {
		found := false
		var target batchResp
		for _, r := range out.Responses {
			if r.LinkID == n.LinkID {
				target = r
				found = true
				break
			}
		}
		if !found {
			if len(out.Responses) == 1 && out.Responses[0].LinkID == "" {
				target = out.Responses[0]
			} else {
				return nil, fmt.Errorf("move %s: batch response did not include the requested link", n.LinkID)
			}
		}
		if !batchCodeOK(target.Response.Code) || target.Response.Error != "" {
			if target.Response.Code == 2500 {
				return nil, fmt.Errorf("move %s: %w (code %d: %s)", n.LinkID, ErrNameConflict, target.Response.Code, target.Response.Error)
			}
			return nil, &BatchItemError{LinkID: n.LinkID, Code: target.Response.Code, Message: target.Response.Error}
		}
	}

	n.ParentLinkID = newParent.LinkID
	n.parentKR = newParent.kr
	n.parentHashKey = newParent.hashKey
	if newParent.VolumeID != "" {
		n.VolumeID = newParent.VolumeID
	}
	linkCopy := *n.link
	linkCopy.ParentLinkID = newParent.LinkID
	linkCopy.Name = nameMsg
	linkCopy.Hash = newHash
	linkCopy.NodePassphrase = passMsg
	linkCopy.NameSignatureEmail = c.addrEmail
	n.link = &linkCopy
	return n, nil
}
