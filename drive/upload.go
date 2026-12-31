package drive

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

// blockSize is the Proton Drive plaintext file block size (4 MiB).
const blockSize = 4 << 20

// Per-block upload retry policy. The api client already retries 429/408/499/5xx
// statuses internally (with full Retry-After on 429/503); uploadBlock retries
// transport errors and exhausted server timeouts a bounded number of times and
// refreshes bare-storage HTTP 404 tokens outside that ordinary budget.
const (
	blockUploadAttempts          = 3
	blockUploadBackoff           = 500 * time.Millisecond
	maxBlockUploadTokenRefreshes = 3
)

// selfVerifyBlockDecrypt decrypts a freshly encrypted block during upload
// self-verification. Overridable in unit tests to inject mismatch faults.
var selfVerifyBlockDecrypt = func(sk *crypto.SessionKey, enc []byte) ([]byte, error) {
	return sk.DecryptBlock(enc)
}

// block is one encrypted, hashed, signed chunk ready for upload. Small files
// keep the ciphertext in memory (enc); large files spill every block to a
// temporary spool file and keep only its offset.
type block struct {
	index    int
	plain    []byte // fixture-only; real uploads track plainLen
	plainLen int
	enc      []byte // nil once spilled to the spool file
	encLen   int
	offset   int64
	hash     []byte
	encSig   string
	verifier []byte
	token    string
}

func (b *block) plainSize() int {
	if b.plainLen > 0 {
		return b.plainLen
	}
	return len(b.plain)
}

func (b *block) encSize() int {
	if b.encLen > 0 {
		return b.encLen
	}
	return len(b.enc)
}

// bytes returns the encrypted block, reading it back from the spool file when
// it was spilled. Called afresh on every upload attempt so retries never reuse
// a partially consumed reader or stale slice.
func (b *block) bytes(spool *os.File) ([]byte, error) {
	if b.enc != nil {
		return b.enc, nil
	}
	if spool == nil {
		return nil, errors.New("block spool file is missing")
	}
	buf := make([]byte, b.encSize())
	n, err := spool.ReadAt(buf, b.offset)
	if err != nil {
		return nil, fmt.Errorf("read block %d from spool: %w", b.index, err)
	}
	if n != len(buf) {
		return nil, fmt.Errorf("read block %d from spool: short read %d of %d bytes", b.index, n, len(buf))
	}
	return buf, nil
}

// blockMemoryBudget is how much encrypted block data one upload may keep in
// RAM before spilling to a spool file, keeping the process bounded on huge
// files.
var blockMemoryBudget = 32 << 20

// closeSpool closes and removes a spilled-block temporary file.
func closeSpool(f *os.File) {
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
}

// computeVerificationToken XORs the verification code with the encrypted block
// data (zero-padded to the code's length) to produce the per-block verifier
// required by Proton's data-integrity v2 upload checks.
func computeVerificationToken(verificationCode, encryptedData []byte) []byte {
	token := make([]byte, len(verificationCode))
	for i := range verificationCode {
		if i < len(encryptedData) {
			token[i] = verificationCode[i] ^ encryptedData[i]
		} else {
			token[i] = verificationCode[i]
		}
	}
	return token
}

// encryptBlockSelfVerified encrypts chunk and decrypts it back to verify the
// exact session key/ciphertext round-trips before upload. On mismatch it
// retries encryption once (official cryptoService/VerifiedBlockEncryption
// behavior) and fails if verification still fails.
func encryptBlockSelfVerified(sk *crypto.SessionKey, chunk []byte) ([]byte, error) {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		enc, err := sk.EncryptBlock(chunk)
		if err != nil {
			return nil, err
		}
		dec, derr := selfVerifyBlockDecrypt(sk, enc)
		if derr == nil && bytes.Equal(dec, chunk) {
			return enc, nil
		}
		if derr != nil {
			lastErr = derr
		} else {
			lastErr = errors.New("self-verified block plaintext mismatch")
		}
	}
	return nil, lastErr
}

// encryptBlocks reads plaintext from r in 4 MiB chunks and returns the
// encrypted blocks, the total plaintext size, and the hex SHA1 digest of the
// full plaintext. Each block's plaintext signature comes from addrKR and is
// encrypted to nodeKR in a non-AEAD packet pair (PKESK v3 + SEIPDv1) matching
// Proton's deprecated per-block EncSignature format. Empty content still
// yields one (empty-plaintext) block: the server rejects a revision without
// blocks. Every block is self-verified by decrypting it before returning.
func encryptBlocks(ctx context.Context, sk *crypto.SessionKey, addrKR, nodeKR *crypto.Keyring, verificationCode []byte, r io.Reader, spoolDir string) ([]*block, *os.File, int64, string, error) {
	var blocks []*block
	var spool *os.File
	var spoolOffset int64
	var memBytes int
	cleanup := func() {
		if spool != nil {
			name := spool.Name()
			_ = spool.Close()
			_ = os.Remove(name)
			spool = nil
		}
	}
	var totalPlain int64
	h := sha1.New()
	buf := make([]byte, blockSize)
	for {
		if err := ctx.Err(); err != nil {
			cleanup()
			return nil, nil, 0, "", fmt.Errorf("upload cancelled: %w", err)
		}
		n, err := io.ReadFull(r, buf)
		if err == io.EOF && len(blocks) > 0 {
			break
		}
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			cleanup()
			return nil, nil, 0, "", fmt.Errorf("read content: %w", err)
		}
		last := err != nil // io.EOF (empty content) or io.ErrUnexpectedEOF
		chunk := buf[:n]
		totalPlain += int64(n)
		if _, err := h.Write(chunk); err != nil {
			cleanup()
			return nil, nil, 0, "", fmt.Errorf("hash content: %w", err)
		}

		enc, err := encryptBlockSelfVerified(sk, chunk)
		if err != nil {
			cleanup()
			return nil, nil, 0, "", fmt.Errorf("encrypt/verify block %d: %w", len(blocks)+1, err)
		}
		sum := sha256.Sum256(enc)

		rawSig, err := addrKR.SignDetachedRaw(chunk)
		if err != nil {
			cleanup()
			return nil, nil, 0, "", fmt.Errorf("sign block %d plaintext: %w", len(blocks)+1, err)
		}
		sigPacket, err := sk.EncryptDetachedSignature(rawSig)
		if err != nil {
			cleanup()
			return nil, nil, 0, "", fmt.Errorf("encrypt block %d signature: %w", len(blocks)+1, err)
		}
		// PKESK v3 (carries cipher octet) MUST wrap the SEIPDv1 signature data
		// packet; pairing AEAD SEIPD with v6 PKESK or SEIPDv1 with v6 PKESK fails
		// packet readers expecting a cipher octet on v3.
		keyPacket, err := sk.EncryptSignatureKeyPacket(nodeKR)
		if err != nil {
			cleanup()
			return nil, nil, 0, "", fmt.Errorf("encrypt block %d signature key packet: %w", len(blocks)+1, err)
		}
		encSig, err := crypto.ArmorPackets(append(keyPacket, sigPacket...))
		if err != nil {
			cleanup()
			return nil, nil, 0, "", fmt.Errorf("armor block %d signature: %w", len(blocks)+1, err)
		}

		blk := &block{
			index:    len(blocks) + 1,
			plainLen: n,
			enc:      enc,
			encLen:   len(enc),
			hash:     sum[:],
			encSig:   encSig,
			verifier: computeVerificationToken(verificationCode, enc),
		}
		blocks = append(blocks, blk)

		if spool == nil {
			memBytes += len(enc)
			if memBytes > blockMemoryBudget {
				dir := spoolDir
				if dir == "" {
					dir = os.TempDir()
				}
				f, serr := os.CreateTemp(dir, ".hadron-spool-*")
				if serr != nil && dir != os.TempDir() {
					f, serr = os.CreateTemp(os.TempDir(), ".hadron-spool-*")
				}
				if serr != nil {
					cleanup()
					return nil, nil, 0, "", fmt.Errorf("create block spool: %w", serr)
				}
				spool = f
			}
		}
		if spool != nil {
			for _, b := range blocks {
				if b.enc == nil {
					continue
				}
				if _, werr := spool.WriteAt(b.enc, spoolOffset); werr != nil {
					cleanup()
					return nil, nil, 0, "", fmt.Errorf("write block %d to spool: %w", b.index, werr)
				}
				b.offset = spoolOffset
				b.enc = nil
				b.plain = nil
				spoolOffset += int64(b.encLen)
			}
		}
		if last {
			break
		}
	}
	return blocks, spool, totalPlain, hex.EncodeToString(h.Sum(nil)), nil
}

// uploadLink is one block upload URL.
type uploadLink struct {
	Index   int
	Token   string
	BareURL string
}

// getVerificationCode fetches the server-side verification code for a draft
// revision. The code is needed to compute each block's upload verifier.
func (c *Client) getVerificationCode(ctx context.Context, volumeID, linkID, revisionID string) ([]byte, error) {
	var resp struct {
		VerificationCode string
	}
	path := fmt.Sprintf("/drive/v2/volumes/%s/links/%s/revisions/%s/verification", volumeID, linkID, revisionID)
	if err := c.api.Get(ctx, path, &resp); err != nil {
		return nil, fmt.Errorf("fetch verification code: %w", err)
	}
	code, err := base64.StdEncoding.DecodeString(resp.VerificationCode)
	if err != nil {
		return nil, fmt.Errorf("decode verification code: %w", err)
	}
	return code, nil
}

const blockURLBatchSize = 100

// requestBlockURLs asks POST /drive/blocks for upload URLs in batches of at
// most 100 blocks. Returned links are ordered to match blocks, and each block's
// token is matched by UploadLink.Index (falling back to position only when
// every entry in the batch omits Index, i.e. all Index==0). ShareID is omitted
// from JSON by api.BlockUploadReq (json:"-"), as is block Hash and Size.
func (c *Client) requestBlockURLs(ctx context.Context, volumeID, shareID, linkID, revID string, blocks []*block) ([]uploadLink, error) {
	ordered := make([]uploadLink, 0, len(blocks))
	for start := 0; start < len(blocks); start += blockURLBatchSize {
		end := start + blockURLBatchSize
		if end > len(blocks) {
			end = len(blocks)
		}
		batch := blocks[start:end]
		blockList := make([]api.BlockUploadInfo, len(batch))
		for i, b := range batch {
			blockList[i] = api.BlockUploadInfo{
				Index:        b.index,
				EncSignature: b.encSig,
				Verifier:     api.BlockUploadVerifier{Token: base64.StdEncoding.EncodeToString(b.verifier)},
			}
		}
		var blockResp struct {
			UploadLinks []uploadLink
		}
		err := c.api.Post(ctx, "/drive/blocks", api.BlockUploadReq{
			AddressID:     c.addrID,
			VolumeID:      volumeID,
			ShareID:       shareID,
			LinkID:        linkID,
			RevisionID:    revID,
			BlockList:     blockList,
			ThumbnailList: []any{},
		}, &blockResp)
		if err != nil {
			return nil, fmt.Errorf("request block URLs: %w", err)
		}
		uls := blockResp.UploadLinks
		if len(uls) != len(batch) {
			return nil, fmt.Errorf("expected %d upload links, got %d", len(batch), len(uls))
		}

		allZeroIndex := true
		for _, ul := range uls {
			if ul.Index != 0 {
				allZeroIndex = false
				break
			}
		}
		if allZeroIndex {
			for i, ul := range uls {
				if ul.BareURL == "" {
					return nil, fmt.Errorf("upload link at position %d has empty BareURL", i)
				}
				batch[i].token = ul.Token
				ordered = append(ordered, ul)
			}
			continue
		}

		want := make(map[int]bool, len(batch))
		for _, b := range batch {
			want[b.index] = true
		}
		byIndex := make(map[int]uploadLink, len(uls))
		for _, ul := range uls {
			if !want[ul.Index] {
				return nil, fmt.Errorf("upload link index %d is outside batch indices %d..%d", ul.Index, batch[0].index, batch[len(batch)-1].index)
			}
			if _, dup := byIndex[ul.Index]; dup {
				return nil, fmt.Errorf("duplicate upload link index %d", ul.Index)
			}
			if ul.BareURL == "" {
				return nil, fmt.Errorf("upload link index %d has empty BareURL", ul.Index)
			}
			byIndex[ul.Index] = ul
		}
		for _, b := range batch {
			ul, ok := byIndex[b.index]
			if !ok {
				return nil, fmt.Errorf("missing upload link for block index %d", b.index)
			}
			b.token = ul.Token
			ordered = append(ordered, ul)
		}
	}
	return ordered, nil
}

// intendedUploadSize returns the seekable reader's remaining size rounded down
// to 100 000-byte precision when above 100 000 bytes, restoring the position.
func intendedUploadSize(r io.Reader) *int64 {
	s, ok := r.(io.Seeker)
	if !ok {
		return nil
	}
	pos, err := s.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil
	}
	end, err := s.Seek(0, io.SeekEnd)
	_, restoreErr := s.Seek(pos, io.SeekStart)
	if err != nil || restoreErr != nil || end < pos {
		return nil
	}
	size := end - pos
	if size <= 100_000 {
		return nil
	}
	rounded := size / 100_000 * 100_000
	return &rounded
}

func isRetryableBlockHTTPStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code == 499 || (code >= 500 && code < 600)
}

// isServerOrTimeoutBlockErr identifies storage timeout/server/throttling
// failures that trigger a sequential 1-worker retry pass in uploadBlocks.
func isServerOrTimeoutBlockErr(err error) bool {
	if err == nil {
		return false
	}
	var apiErr *api.Error
	if errors.As(err, &apiErr) {
		return isRetryableBlockHTTPStatus(apiErr.HTTPStatus)
	}
	return !errors.Is(err, context.Canceled)
}

func blockUploadRetryDelay(apiErr *api.Error, attempt int) time.Duration {
	if apiErr != nil && (apiErr.HTTPStatus == http.StatusTooManyRequests || apiErr.HTTPStatus == http.StatusServiceUnavailable) && apiErr.RetryAfter > 0 {
		return apiErr.RetryAfter
	}
	delay := blockUploadBackoff << attempt
	return delay + time.Duration(rand.Int63n(int64(delay)/2+1))
}

func (c *Client) uploadBlock(ctx context.Context, volumeID, linkID, revID string, b *block, link uploadLink, spool *os.File) error {
	refreshes := 0
	for attempt := 0; attempt < blockUploadAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		data, derr := b.bytes(spool)
		if derr != nil {
			return derr
		}
		err := c.postBlockMultipart(ctx, link.BareURL, b.token, data)
		if err == nil {
			return nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		var apiErr *api.Error
		if errors.As(err, &apiErr) {
			// Bare storage 404 means the upload token expired: re-request upload
			// URLs and retry without consuming the ordinary failure budget.
			if apiErr.HTTPStatus == http.StatusNotFound {
				if refreshes >= maxBlockUploadTokenRefreshes {
					return fmt.Errorf("upload token refresh limit (%d) exceeded: %w", maxBlockUploadTokenRefreshes, err)
				}
				refreshes++
				uls, rerr := c.requestBlockURLs(ctx, volumeID, "", linkID, revID, []*block{b})
				if rerr != nil {
					return fmt.Errorf("refresh upload URL for block %d: %w", b.index, rerr)
				}
				if len(uls) != 1 {
					return fmt.Errorf("refresh upload URL for block %d: got %d links", b.index, len(uls))
				}
				link = uls[0]
				b.token = link.Token
				attempt-- // token refresh does not count against ordinary retries
				continue
			}
			if !isRetryableBlockHTTPStatus(apiErr.HTTPStatus) {
				return err
			}
		}
		if attempt+1 >= blockUploadAttempts {
			return err
		}
		delay := blockUploadRetryDelay(apiErr, attempt)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
	return errors.New("block upload attempts exhausted")
}

func (c *Client) postBlockMultipart(ctx context.Context, rawURL, token string, data []byte) error {
	if err := c.xferAcquireBlock(ctx); err != nil {
		return err
	}
	defer c.xferReleaseBlock()
	return c.api.PostMultipart(ctx, rawURL, map[string]string{"pm-storage-token": token},
		"Block", "blob", data)
}

// uploadBlocks pushes all blocks with a bounded per-file worker pool while
// c.blockSem bounds total concurrent network block uploads client-wide.
// When a multi-worker pool hits server/timeout/transport failures, remaining
// unfinished blocks get one sequential retry pass with a single worker
// (reducing effective upload concurrency to 1 as Proton's backend directs).
func (c *Client) uploadBlocks(ctx context.Context, volumeID, linkID, revID string, blocks []*block, links []uploadLink, totalPlain int64, o transferOptions) error {
	if len(blocks) == 0 {
		return nil
	}
	if len(links) != len(blocks) {
		return fmt.Errorf("upload links count %d does not match blocks count %d", len(links), len(blocks))
	}
	workers := o.parallelism
	if workers <= 0 {
		workers = 1
	}
	if len(blocks) < workers {
		workers = len(blocks)
	}
	jobs := make(chan int, len(blocks))
	for i := range blocks {
		jobs <- i
	}
	close(jobs)

	var transferred atomic.Int64
	var progressMu sync.Mutex
	reportProgress := func(done int64) {
		if o.progress == nil {
			return
		}
		progressMu.Lock()
		defer progressMu.Unlock()
		o.progress(done, totalPlain)
	}

	completed := make([]atomic.Bool, len(blocks))
	var serverFail atomic.Bool

	uploadCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	var errOnce sync.Once
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if err := uploadCtx.Err(); err != nil {
					return
				}
				ul := links[idx]
				if err := c.uploadBlock(uploadCtx, volumeID, linkID, revID, blocks[idx], ul, o.spool); err != nil {
					if isServerOrTimeoutBlockErr(err) {
						serverFail.Store(true)
					}
					errOnce.Do(func() {
						errCh <- fmt.Errorf("upload block %d: %w", blocks[idx].index, err)
						cancel()
					})
					return
				}
				completed[idx].Store(true)
				done := transferred.Add(int64(blocks[idx].plainSize()))
				reportProgress(done)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	firstErr := <-errCh

	// Sequential 1-worker retry pass for uncompleted blocks after server/timeout
	// failures in a multi-worker pool, provided the caller's ctx is still live.
	if firstErr != nil && workers > 1 && serverFail.Load() && ctx.Err() == nil {
		for idx := range blocks {
			if completed[idx].Load() {
				continue
			}
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("upload cancelled: %w", err)
			}
			if err := c.uploadBlock(ctx, volumeID, linkID, revID, blocks[idx], links[idx], o.spool); err != nil {
				return fmt.Errorf("sequential retry of upload block %d: %w (initial error: %v)", blocks[idx].index, err, firstErr)
			}
			completed[idx].Store(true)
			done := transferred.Add(int64(blocks[idx].plainSize()))
			reportProgress(done)
		}
		return nil
	}
	if firstErr != nil {
		return firstErr
	}
	reportProgress(totalPlain)
	return nil
}

// commitRevision activates a draft revision on the official v2 route:
// manifest signature over concatenated raw block hashes plus signed and
// encrypted extended attributes (encrypted to nodeKR with SEIPDv1, signed by
// addrKR). ChecksumVerified reflects block self-verification.
func (c *Client) commitRevision(ctx context.Context, volumeID, linkID, revID string, nodeKR, addrKR *crypto.Keyring, blocks []*block, totalPlain int64, sha1Hex string, modTime *time.Time) (api.RevisionMetadata, error) {
	manifestInput := make([]byte, 0, len(blocks)*sha256.Size)
	blockSizes := make([]int, 0, len(blocks))
	var totalEncrypted int64
	for _, b := range blocks {
		manifestInput = append(manifestInput, b.hash...)
		if totalPlain > 0 {
			blockSizes = append(blockSizes, b.plainSize())
		}
		totalEncrypted += int64(b.encSize())
	}
	manifestSig, err := addrKR.SignDetached(manifestInput)
	if err != nil {
		return api.RevisionMetadata{}, fmt.Errorf("sign manifest: %w", err)
	}
	mtime := time.Now().UTC()
	if modTime != nil && !modTime.IsZero() {
		mtime = modTime.UTC()
	}
	xattrPlain, err := json.Marshal(map[string]any{"Common": map[string]any{
		"ModificationTime": mtime.Format(time.RFC3339),
		"Size":             totalPlain,
		"BlockSizes":       blockSizes,
		"Digests":          map[string]string{"SHA1": sha1Hex},
	}})
	if err != nil {
		return api.RevisionMetadata{}, fmt.Errorf("marshal xattr: %w", err)
	}
	// XAttr is signed with the address key and encrypted to the node key with
	// non-AEAD OpenPGP (SEIPDv1), matching official encryptExtendedAttributes.
	xattr, err := nodeKR.EncryptArmoredSigned(xattrPlain, nil, addrKR)
	if err != nil {
		return api.RevisionMetadata{}, fmt.Errorf("encrypt xattr: %w", err)
	}
	err = c.api.Put(ctx, fmt.Sprintf("/drive/v2/volumes/%s/files/%s/revisions/%s", volumeID, linkID, revID),
		api.CommitRevisionReq{
			ManifestSignature: manifestSig,
			SignatureAddress:  c.addrEmail,
			XAttr:             xattr,
			ChecksumVerified:  true,
		}, nil)
	if err != nil {
		return api.RevisionMetadata{}, fmt.Errorf("commit revision: %w", err)
	}
	return api.RevisionMetadata{
		ID:                revID,
		Size:              totalEncrypted,
		State:             1,
		ManifestSignature: manifestSig,
		SignatureEmail:    c.addrEmail,
		ChecksumVerified:  true,
		XAttr:             xattr,
	}, nil
}

// Upload creates a new file under parent with the given name and content using
// Proton Drive v1.5 AEAD content (PKESK v6 ContentKeyPacket and SEIPDv2
// AES-256-GCM blocks), while node metadata (name, passphrase, XAttr) uses
// non-AEAD SEIPDv1. Node.Size on the returned Node is the stored (encrypted)
// byte count, consistent with List; the plaintext size is in XAttr Common.Size.
// The returned Node carries its unlocked node keyring, passphrase and link
// record and can immediately be passed to Download or UploadRevision.
func (c *Client) Upload(ctx context.Context, parent *Node, name string, r io.Reader, opts ...TransferOption) (ret *Node, retErr error) {
	o := resolveTransferOptions(opts)

	if parent == nil {
		return nil, fmt.Errorf("%w: upload needs a parent folder", ErrUnresolvedNode)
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
	if r == nil {
		return nil, errors.New("upload: nil content reader")
	}
	addrKR := c.signingKeyring()
	if addrKR == nil {
		return nil, fmt.Errorf("%w: no signing address keyring", ErrCryptoVerification)
	}
	intendedSize := intendedUploadSize(r)
	clientUID := c.getClientUID()

	// 1. AEAD v1.5 node key + passphrase (passphrase and name stay SEIPDv1).
	nodePass := crypto.RandomPassphrase(32)
	_, lockedNodeKey, err := crypto.GenerateNodeKeyAEAD("", nodePass)
	if err != nil {
		return nil, fmt.Errorf("generate AEAD node key: %w", err)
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

	// 2. Encrypted + signed name and its lookup hash.
	nameMsg, err := parent.kr.EncryptArmoredSigned([]byte(name), nil, addrKR)
	if err != nil {
		return nil, fmt.Errorf("encrypt name: %w", err)
	}
	nameHash := crypto.NameHash(name, parent.hashKey)

	// 3. AEAD content session key wrapped to the node key (PKESK v6), signed by
	//    the node key (matching official NodeCreation / upload cryptoService).
	sk, err := crypto.GenerateSessionKeyAEAD()
	if err != nil {
		return nil, fmt.Errorf("generate AEAD session key: %w", err)
	}
	ckp, err := sk.ArmorKeyPacketBase64(nodeKR)
	if err != nil {
		return nil, fmt.Errorf("encrypt session key: %w", err)
	}
	ckpSig, err := nodeKR.SignDetached(sk.Key)
	if err != nil {
		return nil, fmt.Errorf("sign session key: %w", err)
	}
	// Clock the node keyring to server time only after wrapping ckp: server
	// Date/x-pm-date headers have 1s resolution, so c.api.Now can briefly
	// precede this brand-new subkey's self-sig timestamp and fail EncryptionKey.
	nodeKR.Clock = c.api.Now

	// 4. Sniff the beginning of the content for MIME detection, then create the
	//    draft file. The full content is encrypted after we have the draft ID.
	sniff := make([]byte, 512)
	sniffN, sniffErr := io.ReadFull(r, sniff)
	if sniffErr != nil && sniffErr != io.EOF && sniffErr != io.ErrUnexpectedEOF {
		return nil, fmt.Errorf("read content: %w", sniffErr)
	}
	sniff = sniff[:sniffN]
	mime := "application/octet-stream"
	if sniffN > 0 {
		mime = http.DetectContentType(sniff)
	}

	createBody := struct {
		ParentLinkID              string
		Name                      string
		Hash                      string
		MIMEType                  string
		ClientUID                 *string
		IntendedUploadSize        *int64
		NodeKey                   string
		NodePassphrase            string
		NodePassphraseSignature   string
		ContentKeyPacket          string
		ContentKeyPacketSignature string
		SignatureAddress          string
	}{
		ParentLinkID:              parent.LinkID,
		Name:                      nameMsg,
		Hash:                      nameHash,
		MIMEType:                  mime,
		ClientUID:                 &clientUID,
		IntendedUploadSize:        intendedSize,
		NodeKey:                   lockedNodeKey,
		NodePassphrase:            nodePassMsg,
		NodePassphraseSignature:   nodePassSig,
		ContentKeyPacket:          ckp,
		ContentKeyPacketSignature: ckpSig,
		SignatureAddress:          c.addrEmail,
	}

	var createResp struct {
		File struct {
			ID         string
			RevisionID string
		}
	}
	createPath := "/drive/v2/volumes/" + parent.VolumeID + "/files"
	err = c.api.Post(ctx, createPath, createBody, &createResp)
	if err != nil {
		var apiErr *api.Error
		if !errors.As(err, &apiErr) || (apiErr.Code != 2500 && apiErr.HTTPStatus != http.StatusConflict) {
			return nil, fmt.Errorf("create file draft: %w", err)
		}
		draftID, found := c.findOwnPendingDraft(ctx, parent.VolumeID, parent.LinkID, nameHash, clientUID, apiErr)
		if !found {
			return nil, fmt.Errorf("create file draft: %w", err)
		}
		if derr := c.deleteDraftNode(ctx, parent.VolumeID, draftID); derr != nil {
			return nil, fmt.Errorf("%w: own draft cleanup failed (%v): %w", ErrDraftConflict, derr, err)
		}
		if err = c.api.Post(ctx, createPath, createBody, &createResp); err != nil {
			return nil, fmt.Errorf("create file draft (retry after own-draft cleanup): %w", err)
		}
	}
	linkID, revID := createResp.File.ID, createResp.File.RevisionID
	if linkID == "" || revID == "" {
		return nil, errors.New("create file draft: response missing file or revision ID")
	}
	committed := false
	defer func() {
		if !committed {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			_ = c.deleteDraftNode(cleanCtx, parent.VolumeID, linkID)
		}
	}()

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("upload cancelled: %w", err)
	}

	// 5. Fetch the server verification code before encrypting blocks.
	verificationCode, err := c.getVerificationCode(ctx, parent.VolumeID, linkID, revID)
	if err != nil {
		return nil, err
	}

	// 6. Read plaintext in blocks, encrypting and self-verifying each one.
	blocks, spool, totalPlain, sha1Hex, err := encryptBlocks(ctx, sk, addrKR, nodeKR, verificationCode,
		io.MultiReader(bytes.NewReader(sniff), r), o.spoolDir)
	if err != nil {
		return nil, err
	}
	var totalEncrypted int64
	for _, b := range blocks {
		totalEncrypted += int64(b.encSize())
	}
	if spool != nil {
		defer closeSpool(spool)
		o.spool = spool
	}

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("upload cancelled: %w", err)
	}

	// 7. Request upload URLs for all blocks.
	links, err := c.requestBlockURLs(ctx, parent.VolumeID, parent.ShareID, linkID, revID, blocks)
	if err != nil {
		return nil, err
	}

	// 8. Upload blocks in parallel with bounded workers and client-wide slots.
	if err := c.uploadBlocks(ctx, parent.VolumeID, linkID, revID, blocks, links, totalPlain, o); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("upload cancelled: %w", err)
	}

	// 9. Commit the revision on the v2 route.
	revMeta, err := c.commitRevision(ctx, parent.VolumeID, linkID, revID, nodeKR, addrKR, blocks, totalPlain, sha1Hex, o.modTime)
	if err != nil {
		return nil, err
	}
	committed = true

	rawLink := &api.Link{
		LinkID:                  linkID,
		ParentLinkID:            parent.LinkID,
		Type:                    NodeTypeFile,
		State:                   1,
		Name:                    nameMsg,
		NameSignatureEmail:      c.addrEmail,
		SignatureEmail:          c.addrEmail,
		Hash:                    nameHash,
		Size:                    totalEncrypted,
		MIMEType:                mime,
		NodeKey:                 lockedNodeKey,
		NodePassphrase:          nodePassMsg,
		NodePassphraseSignature: nodePassSig,
		FileProperties: &api.FileProperties{
			ContentKeyPacket:          ckp,
			ContentKeyPacketSignature: ckpSig,
			ActiveRevision:            revMeta,
		},
	}
	return &Node{
		ShareID:       parent.ShareID,
		VolumeID:      parent.VolumeID,
		LinkID:        linkID,
		ParentLinkID:  parent.LinkID,
		Name:          name,
		Type:          NodeTypeFile,
		Size:          totalEncrypted,
		MIMEType:      mime,
		RevisionID:    revID,
		kr:            nodeKR,
		passphrase:    nodePass,
		parentKR:      parent.kr,
		parentHashKey: parent.hashKey,
		link:          rawLink,
	}, nil
}

// findOwnPendingDraft looks for a pending draft with this name hash whose
// ClientUID matches ours. Other uploaders' drafts are never candidates, and
// ConflictLinkID alone is never treated as proof that a link is a draft. A
// conflict carrying ConflictRevisionID (an active revision exists) is never
// cleaned by deleting a link node.
func (c *Client) findOwnPendingDraft(ctx context.Context, volumeID, parentLinkID, nameHash, clientUID string, apiErr *api.Error) (string, bool) {
	if clientUID == "" {
		return "", false
	}
	var details struct {
		ConflictLinkID          string `json:"ConflictLinkID"`
		ConflictDraftClientUID  string `json:"ConflictDraftClientUID"`
		ConflictDraftRevisionID string `json:"ConflictDraftRevisionID"`
		ConflictRevisionID      string `json:"ConflictRevisionID"`
	}
	if apiErr != nil && len(apiErr.Details) > 0 {
		_ = json.Unmarshal(apiErr.Details, &details)
	}
	if details.ConflictRevisionID != "" {
		return "", false
	}

	var avail struct {
		AvailableHashes []string
		PendingHashes   []struct {
			Hash       string `json:"Hash"`
			LinkID     string `json:"LinkID"`
			RevisionID string `json:"RevisionID"`
			ClientUID  string `json:"ClientUID"`
		} `json:"PendingHashes"`
	}
	path := fmt.Sprintf("/drive/v2/volumes/%s/links/%s/checkAvailableHashes", volumeID, parentLinkID)
	body := struct {
		Hashes    []string `json:"Hashes"`
		ClientUID []string `json:"ClientUID"`
	}{Hashes: []string{nameHash}, ClientUID: []string{clientUID}}
	if err := c.api.Post(ctx, path, body, &avail); err != nil {
		return "", false
	}

	var preferred, fallback string
	for _, p := range avail.PendingHashes {
		if p.ClientUID == "" || p.ClientUID != clientUID || p.Hash != nameHash || p.LinkID == "" {
			continue
		}
		if fallback == "" {
			fallback = p.LinkID
		}
		if details.ConflictLinkID != "" && p.LinkID == details.ConflictLinkID {
			preferred = p.LinkID
		}
	}
	if preferred != "" {
		return preferred, true
	}
	return fallback, fallback != ""
}

// deleteDraftNode deletes a draft link via the verified volume endpoint.
func (c *Client) deleteDraftNode(ctx context.Context, volumeID, linkID string) error {
	if linkID == "" {
		return errors.New("delete draft: empty link ID")
	}
	var out struct {
		Responses []struct {
			LinkID   string
			Response struct {
				Code  int
				Error string
			}
		}
	}
	path := fmt.Sprintf("/drive/v2/volumes/%s/delete_multiple", volumeID)
	if err := c.api.Post(ctx, path, map[string]any{"LinkIDs": []string{linkID}}, &out); err != nil {
		return fmt.Errorf("delete draft %s: %w", linkID, err)
	}
	for _, r := range out.Responses {
		if !batchCodeOK(r.Response.Code) || r.Response.Error != "" {
			return &BatchItemError{LinkID: r.LinkID, Code: r.Response.Code, Message: r.Response.Error}
		}
	}
	return nil
}

// UploadRevision uploads r as a new revision of the existing file f, reusing
// f's existing content session key (so f's ContentKeyPacket and profile — AEAD
// SEIPDv2 for v1.5 files, SEIPDv1 for legacy files — stays valid and Download
// decrypts the new revision with the same key). Returned Node.Size is the
// stored (encrypted) byte count. f must carry its raw link record and content
// key packet (as returned by Upload, List, or Resolve).
func (c *Client) UploadRevision(ctx context.Context, f *Node, r io.Reader, opts ...TransferOption) (*Node, error) {
	o := resolveTransferOptions(opts)

	if f == nil {
		return nil, fmt.Errorf("%w: upload revision needs a file node", ErrUnresolvedNode)
	}
	if f.Type != NodeTypeFile {
		return nil, fmt.Errorf("%w: node %s is not a file", ErrNotAFile, f.LinkID)
	}
	if f.link == nil || f.link.FileProperties == nil || f.link.FileProperties.ContentKeyPacket == "" {
		return nil, fmt.Errorf("%w: file %s has no content key packet link record", ErrCryptoVerification, f.LinkID)
	}
	if f.VolumeID == "" {
		return nil, fmt.Errorf("%w: file %s has no volume ID", ErrCryptoVerification, f.LinkID)
	}
	if r == nil {
		return nil, errors.New("upload revision: nil content reader")
	}
	fileKR, err := c.fileKey(f)
	if err != nil {
		return nil, err
	}
	sk, err := fileKR.SessionKeyFromPacket(f.link.FileProperties.ContentKeyPacket)
	if err != nil {
		return nil, fmt.Errorf("decrypt content key packet: %w", err)
	}
	addrKR := c.signingKeyring()
	if addrKR == nil {
		return nil, fmt.Errorf("%w: no signing address keyring", ErrCryptoVerification)
	}

	currentRevisionID := f.RevisionID
	if currentRevisionID == "" {
		currentRevisionID = f.link.FileProperties.ActiveRevision.ID
	}
	var clientUIDPtr *string
	if uid := c.getClientUID(); uid != "" {
		clientUIDPtr = &uid
	}
	createRevBody := api.CreateRevisionDraftReq{
		CurrentRevisionID:  currentRevisionID,
		ClientUID:          clientUIDPtr,
		IntendedUploadSize: intendedUploadSize(r),
	}
	createRevPath := fmt.Sprintf("/drive/v2/volumes/%s/files/%s/revisions", f.VolumeID, f.LinkID)

	// 1. Create the new draft revision on v2, recovering once from an own
	//    conflicting draft revision (code 2500) when Details confirms our UID.
	var revResp struct {
		Revision struct {
			ID string
		}
	}
	err = c.api.Post(ctx, createRevPath, createRevBody, &revResp)
	if err != nil {
		var apiErr *api.Error
		if !errors.As(err, &apiErr) || apiErr.Code != 2500 {
			return nil, fmt.Errorf("create revision: %w", err)
		}
		var details struct {
			ConflictDraftRevisionID string `json:"ConflictDraftRevisionID"`
			ConflictDraftClientUID  string `json:"ConflictDraftClientUID"`
			ConflictLinkID          string `json:"ConflictLinkID"`
			ConflictRevisionID      string `json:"ConflictRevisionID"`
		}
		if len(apiErr.Details) > 0 {
			_ = json.Unmarshal(apiErr.Details, &details)
		}
		myUID := c.getClientUID()
		if details.ConflictDraftRevisionID == "" || myUID == "" || details.ConflictDraftClientUID == "" || details.ConflictDraftClientUID != myUID {
			return nil, fmt.Errorf("%w: file %s has conflicting draft revision %s (draft client UID %q): %w",
				ErrDraftConflict, f.LinkID, details.ConflictDraftRevisionID, details.ConflictDraftClientUID, err)
		}
		delPath := fmt.Sprintf("/drive/v2/volumes/%s/files/%s/revisions/%s", f.VolumeID, f.LinkID, details.ConflictDraftRevisionID)
		if derr := c.api.Delete(ctx, delPath); derr != nil {
			return nil, fmt.Errorf("%w: delete own conflicting draft revision %s of file %s failed: %w", ErrDraftConflict, details.ConflictDraftRevisionID, f.LinkID, derr)
		}
		if err = c.api.Post(ctx, createRevPath, createRevBody, &revResp); err != nil {
			return nil, fmt.Errorf("%w: create revision retry after deleting own draft %s: %w", ErrDraftConflict, details.ConflictDraftRevisionID, err)
		}
	}
	revID := revResp.Revision.ID
	if revID == "" {
		return nil, errors.New("create revision: response has empty revision ID")
	}
	createdDraft := true
	committed := false
	defer func() {
		if createdDraft && !committed {
			cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
			defer cancel()
			_ = c.api.Delete(cleanCtx, fmt.Sprintf("/drive/v2/volumes/%s/files/%s/revisions/%s",
				f.VolumeID, f.LinkID, revID))
		}
	}()

	verificationCode, err := c.getVerificationCode(ctx, f.VolumeID, f.LinkID, revID)
	if err != nil {
		return nil, err
	}

	// 2. Encrypt and self-verify blocks with the file's session key profile.
	blocks, spool, totalPlain, sha1Hex, err := encryptBlocks(ctx, sk, addrKR, fileKR, verificationCode, r, o.spoolDir)
	if err != nil {
		return nil, err
	}
	var totalEncrypted int64
	for _, b := range blocks {
		totalEncrypted += int64(b.encSize())
	}
	if spool != nil {
		defer closeSpool(spool)
		o.spool = spool
	}

	// 3. Request upload URLs for all blocks.
	links, err := c.requestBlockURLs(ctx, f.VolumeID, f.ShareID, f.LinkID, revID, blocks)
	if err != nil {
		return nil, err
	}
	// 4. Upload blocks in parallel with bounded workers and client-wide slots.
	if err := c.uploadBlocks(ctx, f.VolumeID, f.LinkID, revID, blocks, links, totalPlain, o); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("upload cancelled: %w", err)
	}
	// 5. Commit the revision on v2.
	revMeta, err := c.commitRevision(ctx, f.VolumeID, f.LinkID, revID, fileKR, addrKR, blocks, totalPlain, sha1Hex, o.modTime)
	if err != nil {
		return nil, err
	}
	committed = true

	updatedLink := *f.link
	fpCopy := *f.link.FileProperties
	fpCopy.ActiveRevision = revMeta
	updatedLink.FileProperties = &fpCopy
	updatedLink.Size = totalEncrypted
	f.RevisionID = revID
	f.Size = totalEncrypted
	f.link = &updatedLink

	nLink := updatedLink
	nFP := fpCopy
	nLink.FileProperties = &nFP
	return &Node{
		ShareID:       f.ShareID,
		VolumeID:      f.VolumeID,
		LinkID:        f.LinkID,
		ParentLinkID:  f.ParentLinkID,
		Name:          f.Name,
		Type:          NodeTypeFile,
		Size:          totalEncrypted,
		MIMEType:      f.MIMEType,
		RevisionID:    revID,
		kr:            fileKR,
		passphrase:    f.passphrase,
		parentKR:      f.parentKR,
		parentHashKey: f.parentHashKey,
		link:          &nLink,
	}, nil
}
