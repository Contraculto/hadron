package drive

import (
	"os"
	"time"
)

// ProgressFunc is called as bytes are transferred. done is the number of
// plaintext bytes processed so far; total is the total plaintext size from
// the revision's XAttr Common.Size on download when available, otherwise -1.
type ProgressFunc func(done, total int64)

// TransferOption configures a single upload or download operation.
type TransferOption func(*transferOptions)

type transferOptions struct {
	progress           ProgressFunc
	parallelism        int
	spoolDir           string
	spool              *os.File
	skipManifestVerify bool
	verifyBlockSig     bool
	modTime            *time.Time
}

// WithModificationTime sets the file modification time recorded in Drive XAttr
// metadata (RFC3339). Zero time leaves XAttr modification time at upload time.
func WithModificationTime(t time.Time) TransferOption {
	return func(o *transferOptions) {
		if !t.IsZero() {
			tm := t
			o.modTime = &tm
		}
	}
}

// WithoutManifestVerification skips verification of a downloaded revision's
// manifest signature (and therefore its claimed author). It is only for
// callers that perform their own end-to-end authenticity verification; block
// ciphertext hashes and content-key packet signatures are still checked.
func WithoutManifestVerification() TransferOption {
	return func(o *transferOptions) { o.skipManifestVerify = true }
}

// WithBlockSignatureVerification opts in to per-block EncSignature signature
// checks during Download. Proton's official SDK does not verify block
// EncSignature signatures on download (they are deprecated); block ciphertext
// SHA-256 hashes, OpenPGP SEIPD/AEAD integrity and the manifest signature are
// verified regardless of this option.
func WithBlockSignatureVerification() TransferOption {
	return func(o *transferOptions) { o.verifyBlockSig = true }
}

// WithProgress registers a callback that receives transfer progress. For
// downloads total is the plaintext size decrypted from XAttr Common.Size when
// present, and -1 when unknown; for uploads total is the plaintext byte count.
func WithProgress(fn ProgressFunc) TransferOption {
	return func(o *transferOptions) { o.progress = fn }
}

// WithParallelism sets the number of concurrent block transfers. Values <= 0
// are treated as 1. Total concurrent network block transfers are also bounded
// client-wide by WithBlockConcurrency.
func WithParallelism(n int) TransferOption {
	return func(o *transferOptions) { o.parallelism = n }
}

// WithSpoolDir sets where uploads spill encrypted blocks when a file's content
// does not fit the in-memory block budget. Empty uses os.TempDir(). The
// directory must have room for the file's encrypted size.
func WithSpoolDir(dir string) TransferOption {
	return func(o *transferOptions) { o.spoolDir = dir }
}

func resolveTransferOptions(opts []TransferOption) transferOptions {
	o := transferOptions{parallelism: 8}
	for _, opt := range opts {
		opt(&o)
	}
	if o.parallelism <= 0 {
		o.parallelism = 1
	}
	return o
}
