package drive

import "errors"

var (
	// ErrNotFound means a requested share, folder, or file could not be located.
	ErrNotFound = errors.New("drive: not found")
	// ErrNotAFolder means an operation that requires a folder was called on a file.
	ErrNotAFolder = errors.New("drive: not a folder")
	// ErrNotAFile means an operation that requires a file was called on a folder.
	ErrNotAFile = errors.New("drive: not a file")
	// ErrNoActiveRevision means a file has no active revision to download.
	ErrNoActiveRevision = errors.New("drive: no active revision")
	// ErrCryptoVerification means a signature or hash check failed.
	ErrCryptoVerification = errors.New("drive: cryptographic verification failed")
	// ErrNoHashKey means a folder node is missing its NodeHashKey.
	ErrNoHashKey = errors.New("drive: folder has no hash key")
	// ErrInvalidName means a node name is empty, too long, a dot segment, or
	// contains a path separator or control character.
	ErrInvalidName = errors.New("drive: invalid node name")
	// ErrNodeOutOfSync means the server rejected a link mutation because its
	// hash or revision state is stale (Proton code 2000).
	ErrNodeOutOfSync = errors.New("drive: node is out of sync (stale hash or concurrent modification)")
	// ErrNameConflict means a link with the same name already exists (code 2500).
	ErrNameConflict = errors.New("drive: link name conflict")
	// ErrUnresolvedNode means a node carries no key material — a Search result
	// that was never Resolve'd, or a hand-built node. Operations that need
	// keys fail with it instead of panicking.
	ErrUnresolvedNode = errors.New("drive: node has no key material (unresolved)")
	// ErrMoveCycle means a folder move would place a folder inside itself or
	// one of its descendants (or its parent chain metadata is cyclic).
	ErrMoveCycle = errors.New("drive: folder move would create a cycle")
)
