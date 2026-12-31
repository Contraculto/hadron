package drive

import (
	"context"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

func validateNodeName(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("%w: name is empty", ErrInvalidName)
	case !utf8.ValidString(name):
		return fmt.Errorf("%w: name is not valid UTF-8", ErrInvalidName)
	case utf8.RuneCountInString(name) > 255:
		return fmt.Errorf("%w: name exceeds 255 characters", ErrInvalidName)
	case name == "." || name == "..":
		return fmt.Errorf("%w: dot-segment name %q", ErrInvalidName, name)
	case strings.ContainsAny(name, `/\`):
		return fmt.Errorf("%w: name %q contains a path separator", ErrInvalidName, name)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: name %q contains a control character", ErrInvalidName, name)
		}
	}
	return nil
}

// CreateFolder creates a folder under parent and returns it with its key
// material unlocked, ready for listing and uploads into it.
func (c *Client) CreateFolder(ctx context.Context, parent *Node, name string) (*Node, error) {
	if parent == nil {
		return nil, fmt.Errorf("%w: create folder needs a parent folder", ErrUnresolvedNode)
	}
	if parent.Type != NodeTypeFolder {
		return nil, fmt.Errorf("%w: parent %s is not a folder", ErrNotAFolder, parent.LinkID)
	}
	if parent.kr == nil {
		return nil, fmt.Errorf("%w: folder %s has no keyring", ErrUnresolvedNode, parent.LinkID)
	}
	if len(parent.hashKey) == 0 {
		return nil, fmt.Errorf("%w: parent %s has no hash key", ErrNoHashKey, parent.LinkID)
	}
	if err := validateNodeName(name); err != nil {
		return nil, err
	}
	addrKR := c.signingKeyring()
	if addrKR == nil {
		return nil, fmt.Errorf("%w: no signing address keyring", ErrCryptoVerification)
	}

	nodePass := crypto.RandomPassphrase(32)
	_, lockedNodeKey, err := crypto.GenerateNodeKey("", nodePass)
	if err != nil {
		return nil, fmt.Errorf("generate node key: %w", err)
	}
	nodeKR, err := crypto.UnlockNodeKey(lockedNodeKey, nodePass)
	if err != nil {
		return nil, fmt.Errorf("unlock node key: %w", err)
	}
	nodePassMsg, err := parent.kr.EncryptArmored(nodePass, nil)
	if err != nil {
		return nil, fmt.Errorf("encrypt node passphrase: %w", err)
	}
	nodePassSig, err := addrKR.SignDetached(nodePass)
	if err != nil {
		return nil, fmt.Errorf("sign node passphrase: %w", err)
	}
	nameMsg, err := parent.kr.EncryptArmoredSigned([]byte(name), nil, addrKR)
	if err != nil {
		return nil, fmt.Errorf("encrypt name: %w", err)
	}
	hashKey := crypto.RandomPassphrase(32)
	hashKeyMsg, err := nodeKR.EncryptArmored(hashKey, nil)
	if err != nil {
		return nil, fmt.Errorf("encrypt hash key: %w", err)
	}

	volumeID, err := c.coreVolumeID(ctx, parent)
	if err != nil {
		return nil, err
	}
	req := api.CreateFolderReq{
		ParentLinkID:            parent.LinkID,
		Name:                    nameMsg,
		Hash:                    crypto.NameHash(name, parent.hashKey),
		NodeKey:                 lockedNodeKey,
		NodeHashKey:             hashKeyMsg,
		NodePassphrase:          nodePassMsg,
		NodePassphraseSignature: nodePassSig,
		SignatureEmail:          c.addrEmail,
	}
	var resp struct {
		Folder struct {
			ID string `json:"ID"`
		} `json:"Folder"`
	}
	if err := c.api.Post(ctx, fmt.Sprintf("/drive/v2/volumes/%s/folders", volumeID), req, &resp); err != nil {
		return nil, linkMutationError("create folder", parent.LinkID, err)
	}
	if resp.Folder.ID == "" {
		return nil, fmt.Errorf("create folder: response has empty folder ID")
	}

	linkCopy := &api.Link{
		LinkID:                  resp.Folder.ID,
		ParentLinkID:            parent.LinkID,
		Type:                    NodeTypeFolder,
		State:                   1,
		Name:                    nameMsg,
		Hash:                    req.Hash,
		NameHash:                req.Hash,
		NameSignatureEmail:      c.addrEmail,
		SignatureEmail:          c.addrEmail,
		NodeKey:                 lockedNodeKey,
		NodePassphrase:          nodePassMsg,
		NodePassphraseSignature: nodePassSig,
		FolderProperties: &api.FolderProperties{
			NodeHashKey: hashKeyMsg,
		},
	}
	return &Node{
		ShareID:       parent.ShareID,
		VolumeID:      volumeID,
		LinkID:        resp.Folder.ID,
		ParentLinkID:  parent.LinkID,
		Name:          name,
		Type:          NodeTypeFolder,
		kr:            nodeKR,
		hashKey:       hashKey,
		passphrase:    nodePass,
		parentKR:      parent.kr,
		parentHashKey: parent.hashKey,
		link:          linkCopy,
	}, nil
}
