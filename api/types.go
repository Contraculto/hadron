package api

import (
	"bytes"
	"encoding/json"
)

// Flag decodes Proton's flag fields, which appear as 0/1 in legacy endpoints
// and as JSON booleans in v2 responses (for example VolumeEventsResponse.More).
type Flag int

func (f *Flag) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	switch string(b) {
	case "true":
		*f = 1
	case "false", "null":
		*f = 0
	default:
		var n int
		if err := json.Unmarshal(b, &n); err != nil {
			return err
		}
		*f = Flag(n)
	}
	return nil
}

// Key is a Proton OpenPGP key as returned by the API.
type Key struct {
	ID         string
	PrivateKey string // armored OpenPGP private key
	Token      string // armored PGP message (address keys on migrated accounts); empty => unlock directly
	Signature  string // armored signature of Token
	Primary    int
	Active     int
}

// User is the subset of GET /core/v4/users we need.
type User struct {
	ID    string
	Name  string
	Email string
	Keys  []Key
}

// Address is one entry from GET /core/v4/addresses.
type Address struct {
	ID     string
	Email  string
	Order  int
	Status int
	Keys   []Key
}

// KeySalt is one entry from GET /core/v4/keys/salts.
type KeySalt struct {
	ID      string
	KeySalt string // base64; empty means no salt
}

// ShareMetadata identifies a Drive share.
type ShareMetadata struct {
	ShareID  string
	LinkID   string // root link of the share
	VolumeID string
	Type     int // 1 = main ("My Files"), 2 = standard, 3 = device
	State    int // 1 = active
	Flags    int // 1 = primary
}

// Share is the detailed share record with its locked key.
type Share struct {
	ShareMetadata
	AddressID           string
	AddressKeyID        string
	Key                 string // armored locked share private key
	Passphrase          string // armored PGP message to the address key
	PassphraseSignature string // armored detached signature
}

// Volume is the detailed volume record returned by GET /drive/volumes/{id}.
// Field names follow the server's JSON; UsedSpace/MaxSpace are bytes and are
// zero when the server does not report them.
type Volume struct {
	VolumeID   string
	ShareID    string
	Share      VolumeShareReference
	Type       int
	State      int
	UsedSpace  int64
	MaxSpace   int64
	CreateTime int64
	ModifyTime int64
}

// VolumeShareReference is the main-share reference nested under Volume in v2
// volume responses.
type VolumeShareReference struct {
	ShareID string
	ID      string
	LinkID  string
}

// Link is a Drive node (file or folder) metadata record.
type Link struct {
	LinkID             string
	ParentLinkID       string
	Type               int    // 1 = folder, 2 = file
	Name               string // armored PGP message, encrypted to the parent keyring
	NameSignatureEmail string
	SignatureEmail     string
	Hash               string
	NameHash           string // v2 name hash field; UnmarshalJSON fills Hash when Hash is empty
	Size               int64
	State              int // 0 draft, 1 active, 2 trashed, 3 deleted, 4 restoring
	MIMEType           string
	CreateTime         int64
	ModifyTime         int64

	NodeKey                 string
	NodePassphrase          string
	NodePassphraseSignature string

	FileProperties   *FileProperties
	FolderProperties *FolderProperties
}

// FileProperties holds per-file crypto material.
type FileProperties struct {
	ContentKeyPacket          string // base64 PKESK packet to the node key
	ContentKeyPacketSignature string
	ActiveRevision            RevisionMetadata
}

// FolderProperties holds per-folder crypto material.
type FolderProperties struct {
	NodeHashKey string // armored PGP message to the node key
	XAttr       string // armored XAttr metadata
}

// RevisionMetadata describes one file revision.
type RevisionMetadata struct {
	ID                string
	Size              int64
	CreateTime        int64
	ManifestSignature string
	State             int // 0 draft, 1 active, 2 obsolete, 3 deleted
	Thumbnail         int
	SignatureEmail    string
	ChecksumVerified  bool
	XAttr             string
}

// Block is one encrypted file block with its fetch URL.
type Block struct {
	Index          int
	BareURL        string
	Token          string // pm-storage-token header value
	Hash           string // base64 SHA-256 of the encrypted block
	EncSignature   string // armored: plaintext signature encrypted to the node key
	SignatureEmail string
}

// VolumeEventLatest is the response from GET /drive/volumes/{volumeID}/events/latest.
type VolumeEventLatest struct {
	EventID string
}

// VolumeEventLink is the minimal Link data carried in a volume event.
type VolumeEventLink struct {
	LinkID       string
	ParentLinkID string
	IsTrashed    bool
	IsShared     bool
}

// VolumeEvent is one node-level change in a volume event chain.
type VolumeEvent struct {
	EventType int // 0 = delete, 1 = create, 2/3 = update
	EventID   string
	Link      VolumeEventLink
}

// VolumeEventsResponse is the response from GET /drive/v2/volumes/{volumeID}/events/{eventID}.
type VolumeEventsResponse struct {
	EventID                        string
	More                           Flag // 1 if more events follow
	Refresh                        Flag // >0 means the server requests a full refresh
	ConvertibleExternalInvitations []struct {
		LinkID string
	}
	Events []VolumeEvent
}

// Revision is a file revision with its block list.
type Revision struct {
	RevisionMetadata
	Blocks []Block
}

// CreateFileReq creates a draft file link.
type CreateFileReq struct {
	ParentLinkID              string
	Name                      string // armored, encrypted to parent KR, signed with address key
	Hash                      string // HMAC-SHA256 of name with parent NodeHashKey
	MIMEType                  string
	ContentKeyPacket          string
	ContentKeyPacketSignature string
	NodeKey                   string
	NodePassphrase            string
	NodePassphraseSignature   string
	SignatureAddress          string // email of the signing address

	// v2 fields.
	ClientUID          *string `json:"ClientUID,omitempty"`
	IntendedUploadSize *int64  `json:"IntendedUploadSize,omitempty"`
}

// CreateFolderReq creates a folder link.
type CreateFolderReq struct {
	ParentLinkID string
	Name         string // armored, encrypted to parent KR, signed with address key
	Hash         string // HMAC-SHA256 of name with parent NodeHashKey

	NodeKey     string
	NodeHashKey string // armored, encrypted to the node key

	NodePassphrase          string
	NodePassphraseSignature string

	SignatureAddress string `json:",omitempty"` // deprecated; omitted on v2 folder create
	SignatureEmail   string `json:",omitempty"` // v2 folder create field
	XAttr            string `json:",omitempty"` // armored XAttr metadata
}

// BlockUploadVerifier carries the per-block verification token required by
// Proton's data-integrity v2 upload checks.
type BlockUploadVerifier struct {
	Token string
}

// BlockUploadInfo describes one block to get an upload URL for.
type BlockUploadInfo struct {
	Index        int
	Size         int64 `json:"-"` // deprecated: omitted from /drive/blocks requests
	EncSignature string
	Hash         string `json:"-"` // deprecated: omitted from /drive/blocks requests
	Verifier     BlockUploadVerifier
}

// BlockUploadReq requests upload URLs.
type BlockUploadReq struct {
	AddressID     string
	VolumeID      string
	ShareID       string `json:"-"`
	LinkID        string
	RevisionID    string
	BlockList     []BlockUploadInfo
	ThumbnailList []any `json:"ThumbnailList"`
}

// BlockToken associates a block index with the token returned by the block
// upload URL request, which must be replayed at revision commit time.
type BlockToken struct {
	Index int
	Token string
}

// TrashLinksReq is the body for POST /drive/v2/volumes/{volumeID}/trash_multiple.
type TrashLinksReq struct {
	LinkIDs []string
}

// CommitRevisionReq activates a draft revision.
type CommitRevisionReq struct {
	ManifestSignature string // armored sig of concatenated raw block SHA-256 hashes, address key
	SignatureAddress  string
	XAttr             string // armored JSON metadata encrypted with the node key
	ChecksumVerified  bool
	Photo             any          `json:"Photo"` // null for Drive files
	BlockList         []BlockToken `json:"-"`     // legacy v1 field; omitted on v2 commit
}

// CreateRevisionDraftReq creates a draft revision on an existing file.
type CreateRevisionDraftReq struct {
	CurrentRevisionID  string
	ClientUID          *string `json:"ClientUID"`
	IntendedUploadSize *int64  `json:"IntendedUploadSize"`
}

// RenameLinkReq renames a link. The name is re-encrypted to the link's parent
// keyring and re-hashed with the parent's NodeHashKey.
type RenameLinkReq struct {
	Name               string // armored, encrypted to parent KR, signed with address key
	Hash               string // HMAC-SHA256 of the new name with the parent NodeHashKey
	OriginalHash       string // HMAC-SHA256 of the previous name
	NameSignatureEmail string
}

// MoveLinkReq re-parents a link. For user-owned links the JSON body carries only
// the six populated fields; anonymous-link signature fields and deprecated
// fields are omitted when empty via omitempty tags.
type MoveLinkReq struct {
	ParentLinkID            string
	Name                    string
	NameSignatureEmail      string
	Hash                    string
	OriginalHash            string  `json:",omitempty"`
	NodePassphrase          string  // PKESK to new parent + unchanged original data packet
	NodePassphraseSignature string  `json:",omitempty"`  // anonymous links only
	SignatureAddress        string  `json:",omitempty"`  // deprecated; omit on move
	SignatureEmail          string  `json:",omitempty"`  // anonymous links only
	ContentHash             *string `json:"ContentHash"` // null for non-photo links
}

// UnmarshalJSON decodes a Link and normalizes v2 NameHash into Hash when the
// legacy Hash field is absent, so callers always have a name hash to compare.
func (l *Link) UnmarshalJSON(data []byte) error {
	type plainLink Link
	var v plainLink
	if err := json.Unmarshal(data, &v); err != nil {
		return err
	}
	*l = Link(v)
	if l.Hash == "" {
		l.Hash = l.NameHash
	}
	return nil
}
