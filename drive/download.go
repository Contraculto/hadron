package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

const (
	revisionBlockPageSize  = 20
	maxRevisionBlocks      = 1_000_000
	maxRevisionPages       = 100_000
	maxBlockCiphertextSize = 16 << 20
)

// Download fetches and decrypts a file node. Before returning a reader it
// verifies the revision's manifest signature over the (Type-sorted) thumbnail
// and block hashes and the content-key packet signature when present, and
// checks block indices are contiguous from 1. Streaming verifies every block's
// ciphertext SHA-256, OpenPGP SEIPDv1 MDC / SEIPDv2 AEAD integrity (bounded per
// block), and — only when WithBlockSignatureVerification is set — per-block
// EncSignature. Per-block EncSignature is deprecated and not verified by
// default, matching Proton's official SDK.
func (c *Client) Download(ctx context.Context, f *Node, opts ...TransferOption) (io.ReadCloser, error) {
	o := resolveTransferOptions(opts)

	if f == nil {
		return nil, fmt.Errorf("%w: download needs a file node", ErrUnresolvedNode)
	}
	if f.Type != NodeTypeFile {
		return nil, fmt.Errorf("%w: node %s is not a file", ErrNotAFile, f.LinkID)
	}
	if f.link == nil {
		return nil, fmt.Errorf("%w: file %s (Resolve a Search result first)", ErrUnresolvedNode, f.LinkID)
	}
	fp := f.link.FileProperties
	if fp == nil || fp.ActiveRevision.ID == "" {
		return nil, fmt.Errorf("%w: file %s has no active revision", ErrNoActiveRevision, f.LinkID)
	}
	fileKR, err := c.fileKey(f)
	if err != nil {
		return nil, err
	}
	sk, err := fileKR.SessionKeyFromPacket(fp.ContentKeyPacket)
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt session key of %s: %w", ErrCryptoVerification, f.LinkID, err)
	}
	if fp.ContentKeyPacketSignature != "" {
		// Official decryptContentKeyPacket passes [nodeKey, ...keyVerificationKeys]:
		// the node key itself is always accepted for CKP (current SDKs sign CKP
		// with the node key); keyVerificationKeys are SignatureEmail's keys when
		// set, else parent node keys. Claimed email is link.SignatureEmail
		// (never NameSignatureEmail).
		ckpCands := []*crypto.Keyring{fileKR}
		if f.link.SignatureEmail != "" {
			if kr, ok := c.xferPublicKeyringForEmail(ctx, f.link.SignatureEmail); ok {
				ckpCands = append(ckpCands, kr)
			}
		} else if f.parentKR != nil {
			ckpCands = append(ckpCands, f.parentKR)
		}
		if !verifyWithAny(ckpCands, sk.Key, []byte(fp.ContentKeyPacketSignature)) {
			return nil, fmt.Errorf("%w: content key packet signature of %s", ErrCryptoVerification, f.LinkID)
		}
	}

	listing, err := c.revisionBlocks(ctx, f, fp.ActiveRevision.ID)
	if err != nil {
		return nil, err
	}
	if !o.skipManifestVerify {
		if listing.manifestSig == "" {
			return nil, fmt.Errorf("%w: revision %s has no manifest signature", ErrCryptoVerification, fp.ActiveRevision.ID)
		}
		manifestInput, err := manifestBytes(listing)
		if err != nil {
			return nil, err
		}
		cands := c.verificationKeyrings(ctx, listing.signerEmail, fileKR)
		if !verifyWithAny(cands, manifestInput, []byte(listing.manifestSig)) {
			return nil, fmt.Errorf("%w: manifest signature of %s", ErrCryptoVerification, f.LinkID)
		}
	}

	// Plaintext size and per-block sizes come from signed XAttr metadata. Never
	// use ActiveRevision.Size (encrypted byte count) as a plaintext progress
	// total; fall back to total=-1 and the 4 MiB protocol block cap when XAttr
	// is missing or undecryptable.
	progressTotal := int64(-1)
	blockCaps := make([]int64, len(listing.blocks))
	for i := range blockCaps {
		blockCaps[i] = blockSize
	}
	xattrArmor := fp.ActiveRevision.XAttr
	if xattrArmor == "" {
		xattrArmor = listing.xattr
	}
	if xattrArmor != "" {
		if xaPlain, xerr := fileKR.DecryptArmored(xattrArmor); xerr == nil {
			var xa struct {
				Common struct {
					Size       int64
					BlockSizes []int64
				}
			}
			if json.Unmarshal(xaPlain, &xa) == nil {
				if xa.Common.Size > 0 {
					progressTotal = xa.Common.Size
				}
				for i := range blockCaps {
					if i < len(xa.Common.BlockSizes) && xa.Common.BlockSizes[i] > 0 && xa.Common.BlockSizes[i] <= blockSize {
						blockCaps[i] = xa.Common.BlockSizes[i]
					}
				}
			}
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	return &blockReader{
		c:              c,
		ctx:            ctx,
		cancel:         cancel,
		node:           f,
		fileKR:         fileKR,
		revID:          fp.ActiveRevision.ID,
		signerHint:     listing.signerEmail,
		sk:             sk,
		blocks:         listing.blocks,
		blockCaps:      blockCaps,
		total:          progressTotal,
		progress:       o.progress,
		workers:        o.parallelism,
		verifyBlockSig: o.verifyBlockSig,
		results:        make([]*blockResult, len(listing.blocks)),
		refreshCounts:  make(map[int]int),
		cond:           sync.NewCond(&sync.Mutex{}),
	}, nil
}

type revisionListing struct {
	blocks          []api.Block
	manifestSig     string
	signerEmail     string
	xattr           string
	thumbnailHashes []string
}

// revisionBlocks reads a revision's block list and manifest metadata from the
// official v2 route, advancing FromBlockIndex by lastBlockIndex+1 until the
// server returns an empty Blocks array.
func (c *Client) revisionBlocks(ctx context.Context, f *Node, revID string) (*revisionListing, error) {
	var all []api.Block
	seen := map[int]bool{}
	from := 1
	out := &revisionListing{}
	for page := 0; ; page++ {
		if page >= maxRevisionPages {
			return nil, fmt.Errorf("get revision blocks: exceeded %d pages for revision %s", maxRevisionPages, revID)
		}
		var revResp struct {
			Revision struct {
				ID                string
				ManifestSignature string
				Size              int64
				State             int
				SignatureEmail    string
				XAttr             string
				Blocks            []api.Block
				Thumbnails        []struct {
					Hash string
					Type int
				}
			}
		}
		path := fmt.Sprintf("/drive/v2/volumes/%s/files/%s/revisions/%s?PageSize=%d&FromBlockIndex=%d",
			f.VolumeID, f.LinkID, revID, revisionBlockPageSize, from)
		if err := c.api.Get(ctx, path, &revResp); err != nil {
			return nil, fmt.Errorf("get revision: %w", err)
		}
		rev := revResp.Revision
		if rev.ID != "" && rev.ID != revID {
			return nil, fmt.Errorf("%w: requested revision %s but server returned %s", ErrCryptoVerification, revID, rev.ID)
		}
		if from == 1 {
			out.manifestSig = rev.ManifestSignature
			out.signerEmail = rev.SignatureEmail
			out.xattr = rev.XAttr
			if len(rev.Thumbnails) > 0 {
				thumbs := append([]struct {
					Hash string
					Type int
				}{}, rev.Thumbnails...)
				sort.SliceStable(thumbs, func(i, j int) bool { return thumbs[i].Type < thumbs[j].Type })
				out.thumbnailHashes = make([]string, 0, len(thumbs))
				for _, th := range thumbs {
					out.thumbnailHashes = append(out.thumbnailHashes, th.Hash)
				}
			}
		}

		pageBlocks := rev.Blocks
		if len(pageBlocks) == 0 {
			break
		}
		maxIdx := 0
		for _, b := range pageBlocks {
			if seen[b.Index] {
				return nil, fmt.Errorf("%w: revision %s repeated block index %d", ErrCryptoVerification, revID, b.Index)
			}
			seen[b.Index] = true
			if b.Index > maxIdx {
				maxIdx = b.Index
			}
			all = append(all, b)
		}
		next := maxIdx + 1
		if next <= from {
			return nil, fmt.Errorf("get revision blocks: non-advancing FromBlockIndex %d after page (max index %d)", from, maxIdx)
		}
		if len(all) > maxRevisionBlocks {
			return nil, fmt.Errorf("get revision blocks: revision %s exceeds maximum of %d blocks", revID, maxRevisionBlocks)
		}
		from = next
	}
	if len(all) == 0 {
		return nil, fmt.Errorf("%w: revision %s has no blocks", ErrNoActiveRevision, revID)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Index < all[j].Index })
	for i, b := range all {
		if b.Index != i+1 {
			return nil, fmt.Errorf("%w: revision %s blocks are not contiguous (position %d has index %d)",
				ErrCryptoVerification, revID, i+1, b.Index)
		}
		if b.BareURL == "" || b.Hash == "" {
			return nil, fmt.Errorf("%w: revision %s block %d missing BareURL or Hash", ErrCryptoVerification, revID, b.Index)
		}
	}
	out.blocks = all
	return out, nil
}

func manifestBytes(listing *revisionListing) ([]byte, error) {
	input := make([]byte, 0, (len(listing.thumbnailHashes)+len(listing.blocks))*sha256.Size)
	for i, h := range listing.thumbnailHashes {
		if h == "" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("%w: decode thumbnail %d hash: %w", ErrCryptoVerification, i+1, err)
		}
		input = append(input, raw...)
	}
	for _, b := range listing.blocks {
		raw, err := base64.StdEncoding.DecodeString(b.Hash)
		if err != nil {
			return nil, fmt.Errorf("%w: decode block %d hash: %w", ErrCryptoVerification, b.Index, err)
		}
		input = append(input, raw...)
	}
	return input, nil
}

func (c *Client) keysAddressIDs() []string {
	if c.keys == nil || len(c.keys.Addresses) == 0 {
		return nil
	}
	ids := make([]string, 0, len(c.keys.Addresses))
	for id := range c.keys.Addresses {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// verificationKeyrings returns the exact verification key set for a manifest
// (or explicitly opted-in block signature) whose signer email is email:
// public keys for that exact email only when non-empty (own address keyring if
// own email, else fetched external public keys; nil when unavailable), and
// [fileKR] (node key) ONLY when email is empty.
func (c *Client) verificationKeyrings(ctx context.Context, email string, fileKR *crypto.Keyring) []*crypto.Keyring {
	if email != "" {
		kr, ok := c.xferPublicKeyringForEmail(ctx, email)
		if !ok {
			return nil
		}
		return []*crypto.Keyring{kr}
	}
	if fileKR != nil {
		return []*crypto.Keyring{fileKR}
	}
	return nil
}

func verifyWithAny(cands []*crypto.Keyring, plain, sig []byte) bool {
	if len(sig) == 0 {
		return false
	}
	for _, kr := range cands {
		if kr == nil {
			continue
		}
		if err := kr.VerifyDetached(plain, string(sig)); err == nil {
			return true
		}
		if err := kr.VerifyDetachedRaw(plain, sig); err == nil {
			return true
		}
	}
	return false
}

type blockResult struct {
	data []byte
	err  error
}

type blockReader struct {
	c              *Client
	ctx            context.Context
	cancel         context.CancelFunc
	node           *Node
	fileKR         *crypto.Keyring
	revID          string
	signerHint     string
	sk             *crypto.SessionKey
	blocks         []api.Block
	blockCaps      []int64
	total          int64
	progress       ProgressFunc
	workers        int
	verifyBlockSig bool

	idx  int
	buf  []byte
	off  int
	done atomic.Int64

	results       []*blockResult
	started       bool
	finished      bool
	cond          *sync.Cond
	credits       chan struct{} // bounds blocks fetched ahead of the consumer
	err           error         // sticky read error
	refreshMu     sync.Mutex
	refreshCounts map[int]int
}

func (r *blockReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	for r.off >= len(r.buf) && r.idx < len(r.blocks) {
		if err := r.next(); err != nil {
			r.err = err
			return 0, err
		}
	}
	if r.off >= len(r.buf) {
		return 0, io.EOF
	}
	n := copy(p, r.buf[r.off:])
	r.off += n
	return n, nil
}

func (r *blockReader) Close() error {
	r.cancel()
	return nil
}

func (r *blockReader) next() error {
	if !r.started {
		r.started = true
		r.startPrefetch()
	}
	plain, err := r.waitBlock(r.idx)
	if err != nil {
		return fmt.Errorf("block %d: %w", r.blocks[r.idx].Index, err)
	}
	r.releaseCredit()
	r.buf = plain
	r.off = 0
	r.idx++
	if r.progress != nil {
		done := r.done.Add(int64(len(plain)))
		r.progress(done, r.total)
	}
	return nil
}

func (r *blockReader) startPrefetch() {
	if len(r.blocks) == 0 {
		r.finished = true
		return
	}
	workers := r.workers
	if len(r.blocks) < workers {
		workers = len(r.blocks)
	}
	jobs := make(chan int, len(r.blocks))
	for i := range r.blocks {
		jobs <- i
	}
	close(jobs)
	// One credit per worker slot: a worker may only fetch the next block after
	// the consumer has taken a previous one. Without this, prefetching a large
	// file kept fetching and holding every block in results, unbounded.
	r.credits = make(chan struct{}, workers)
	for i := 0; i < workers; i++ {
		r.credits <- struct{}{}
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				select {
				case <-r.ctx.Done():
					r.setBlock(idx, nil, r.ctx.Err())
					continue
				case <-r.credits:
				}
				if err := r.ctx.Err(); err != nil {
					r.releaseCredit()
					r.setBlock(idx, nil, err)
					continue
				}
				data, err := r.fetchBlock(idx)
				r.setBlock(idx, data, err)
			}
		}()
	}
	go func() {
		wg.Wait()
		r.setFinished()
	}()
}

// releaseCredit returns one prefetch slot to the workers.
func (r *blockReader) releaseCredit() {
	if r.credits == nil {
		return
	}
	select {
	case r.credits <- struct{}{}:
	default:
	}
}

func (r *blockReader) fetchRaw(rawURL, token string) ([]byte, error) {
	if err := r.c.xferAcquireBlock(r.ctx); err != nil {
		return nil, err
	}
	defer r.c.xferReleaseBlock()
	return r.c.api.GetRawLimit(r.ctx, rawURL, map[string]string{"pm-storage-token": token}, maxBlockCiphertextSize)
}

func (r *blockReader) claimTokenRefresh(blockIndex int) bool {
	r.refreshMu.Lock()
	defer r.refreshMu.Unlock()
	if r.refreshCounts == nil {
		r.refreshCounts = make(map[int]int)
	}
	if r.refreshCounts[blockIndex] >= 1 {
		return false
	}
	r.refreshCounts[blockIndex]++
	return true
}

func (r *blockReader) fetchBlock(idx int) ([]byte, error) {
	b := r.blocks[idx]
	enc, err := r.fetchRaw(b.BareURL, b.Token)
	if err != nil && isStorageTokenExpired(err) && r.claimTokenRefresh(b.Index) {
		// Expired storage download token (bare storage 404): re-fetch single
		// block metadata via v2 route with its 1-based block index and retry
		// once with fresh BareURL/Token. Hash must not be swapped.
		fresh, rerr := r.refreshBlockURL(b.Index)
		if rerr != nil {
			return nil, fmt.Errorf("%w: refresh block %d URL: %v (fetch err: %w)", ErrCryptoVerification, b.Index, rerr, err)
		}
		enc, err = r.fetchRaw(fresh.BareURL, fresh.Token)
	}
	if err != nil {
		return nil, fmt.Errorf("fetch block %d: %w", b.Index, err)
	}
	sum := sha256.Sum256(enc)
	wantHash, err := base64.StdEncoding.DecodeString(b.Hash)
	if err != nil || !bytes.Equal(sum[:], wantHash) {
		return nil, fmt.Errorf("%w: block %d: hash mismatch", ErrCryptoVerification, b.Index)
	}
	maxPlain := int64(blockSize)
	if idx < len(r.blockCaps) && r.blockCaps[idx] > 0 {
		maxPlain = r.blockCaps[idx]
	}
	plain, err := r.sk.DecryptBlockLimit(enc, maxPlain)
	if err != nil {
		return nil, fmt.Errorf("%w: decrypt block %d: %w", ErrCryptoVerification, b.Index, err)
	}
	if r.verifyBlockSig && b.EncSignature != "" {
		decKR := r.fileKR
		if decKR == nil {
			decKR = r.node.kr
		}
		if decKR == nil {
			return nil, fmt.Errorf("%w: decrypt block %d signature: no node keyring", ErrCryptoVerification, b.Index)
		}
		sig, err := decKR.DecryptArmored(b.EncSignature)
		if err != nil {
			return nil, fmt.Errorf("%w: decrypt block %d signature: %w", ErrCryptoVerification, b.Index, err)
		}
		email := b.SignatureEmail
		if email == "" {
			email = r.signerHint
		}
		cands := r.c.verificationKeyrings(r.ctx, email, r.fileKR)
		// New uploads store a binary detached signature; older uploads store an
		// armored detached signature. verifyWithAny accepts either.
		if !verifyWithAny(cands, plain, sig) {
			return nil, fmt.Errorf("%w: verify block %d signature", ErrCryptoVerification, b.Index)
		}
	}
	return plain, nil
}

func isStorageTokenExpired(err error) bool {
	var apiErr *api.Error
	return errors.As(err, &apiErr) && apiErr.HTTPStatus == http.StatusNotFound
}

func (r *blockReader) refreshBlockURL(blockIndex int) (*api.Block, error) {
	var revResp struct {
		Revision struct {
			ID     string
			Blocks []api.Block
		}
	}
	path := fmt.Sprintf("/drive/v2/volumes/%s/files/%s/revisions/%s?PageSize=1&FromBlockIndex=%d",
		r.node.VolumeID, r.node.LinkID, r.revID, blockIndex)
	if err := r.c.api.Get(r.ctx, path, &revResp); err != nil {
		return nil, err
	}
	if id := revResp.Revision.ID; id != "" && id != r.revID {
		return nil, fmt.Errorf("refreshed revision ID %s does not match %s", id, r.revID)
	}
	if len(revResp.Revision.Blocks) == 0 {
		return nil, fmt.Errorf("single-block refresh returned no blocks for index %d", blockIndex)
	}
	nb := revResp.Revision.Blocks[0]
	if nb.Index != blockIndex {
		return nil, fmt.Errorf("single-block refresh returned index %d, want %d", nb.Index, blockIndex)
	}
	if nb.BareURL == "" {
		return nil, fmt.Errorf("single-block refresh returned empty BareURL")
	}
	wantHash := r.blocks[0].Hash
	for i := range r.blocks {
		if r.blocks[i].Index == blockIndex {
			wantHash = r.blocks[i].Hash
			break
		}
	}
	if nb.Hash != "" && nb.Hash != wantHash {
		return nil, fmt.Errorf("%w: refreshed block %d hash differs from manifest", ErrCryptoVerification, blockIndex)
	}
	return &nb, nil
}

func (r *blockReader) setBlock(idx int, data []byte, err error) {
	r.cond.L.Lock()
	defer r.cond.L.Unlock()
	r.results[idx] = &blockResult{data: data, err: err}
	r.cond.Broadcast()
}

func (r *blockReader) setFinished() {
	r.cond.L.Lock()
	defer r.cond.L.Unlock()
	r.finished = true
	r.cond.Broadcast()
}

func (r *blockReader) waitBlock(idx int) ([]byte, error) {
	r.cond.L.Lock()
	defer r.cond.L.Unlock()
	for r.results[idx] == nil && !r.finished {
		r.cond.Wait()
	}
	res := r.results[idx]
	r.results[idx] = nil // drop the reference once consumed
	if res != nil {
		return res.data, res.err
	}
	return nil, r.ctx.Err()
}
