package drive

import "errors"

var (
	// ErrDraftConflict means creating a file or revision draft conflicted with
	// an existing draft that cannot be automatically removed (another client's
	// draft, a missing ClientUID, or a failed own-draft cleanup). Official
	// conflict details (ConflictDraftRevisionID, etc.) are included in the text.
	ErrDraftConflict = errors.New("drive: draft conflict")

	// ErrVolumeLost means the volume events stream is no longer accessible for
	// this account (API code 2501 or HTTP 404, or NotFoundAPIError): access to
	// the volume was lost and callers should stop polling it.
	ErrVolumeLost = errors.New("drive: volume no longer accessible for events")
)
