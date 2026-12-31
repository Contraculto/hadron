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
	"net/http/httptest"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

type xferDLRig struct {
	w         *world
	fileKR    *crypto.Keyring
	sk        *crypto.SessionKey
	link      *api.Link
	chunks    [][]byte
	encBlocks [][]byte
	pass      []byte

	manifestSig string
	signerEmail string
	revID       string
	revRespID   string
	xattr       string
	thumbs      []map[string]any

	// customBlocks, when non-nil, overrides block objects returned in Revision.
	customBlocks func(from, pageSize int) []map[string]any
	blobURL      func(index int) string
	blobToken    func(index int) string

	srvURL   string
	extKeys  map[string]string
	keyCalls *atomic.Int32
	blobHits *atomic.Int32
	mu       sync.Mutex
}

func newXferDLRig(t *testing.T, w *world, plaintext []byte, aead bool) *xferDLRig {
	return newXferDLRigChunks(t, w, [][]byte{plaintext}, aead)
}

func newXferDLRigChunks(t *testing.T, w *world, chunks [][]byte, aead bool) *xferDLRig {
	t.Helper()
	nodePass := crypto.RandomPassphrase(32)
	_, nodeArmor, err := crypto.GenerateNodeKey("fnode", nodePass)
	if err != nil {
		t.Fatal(err)
	}
	fileKR, err := crypto.UnlockNodeKey(nodeArmor, nodePass)
	if err != nil {
		t.Fatal(err)
	}
	passMsg, err := w.rootKR.EncryptArmored(nodePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	var sk *crypto.SessionKey
	if aead {
		sk, err = crypto.GenerateSessionKeyAEAD()
	} else {
		sk, err = crypto.GenerateSessionKey()
	}
	if err != nil {
		t.Fatal(err)
	}
	ckp, err := sk.ArmorKeyPacketBase64(fileKR)
	if err != nil {
		t.Fatal(err)
	}
	ckpSig, err := fileKR.SignDetached(sk.Key)
	if err != nil {
		t.Fatal(err)
	}
	rig := &xferDLRig{
		w: w, fileKR: fileKR, sk: sk, pass: nodePass,
		chunks: chunks, revID: "rev1", revRespID: "rev1",
		extKeys: map[string]string{}, keyCalls: new(atomic.Int32), blobHits: new(atomic.Int32),
	}
	var totalEnc int64
	for _, chunk := range chunks {
		enc, err := sk.EncryptBlock(chunk)
		if err != nil {
			t.Fatal(err)
		}
		rig.encBlocks = append(rig.encBlocks, enc)
		totalEnc += int64(len(enc))
	}
	rig.link = &api.Link{
		LinkID: "df1", ParentLinkID: w.rootID, Type: NodeTypeFile, State: 1,
		Name: "data.bin", Size: totalEnc, NodeKey: nodeArmor, NodePassphrase: passMsg,
		FileProperties: &api.FileProperties{
			ContentKeyPacket: ckp, ContentKeyPacketSignature: ckpSig,
			ActiveRevision: api.RevisionMetadata{ID: "rev1", Size: totalEnc, State: 1},
		},
	}
	rig.manifestSig = rig.signManifestWith(t, w.addrKR)
	rig.signerEmail = w.addrEmail
	return rig
}

func (r *xferDLRig) setServerURL(u string) {
	r.srvURL = u
}

func (r *xferDLRig) plainAll() []byte {
	return bytes.Join(r.chunks, nil)
}

func (r *xferDLRig) sortedBlocksCopy() []map[string]any {
	out := make([]map[string]any, 0, len(r.encBlocks))
	for i, enc := range r.encBlocks {
		idx := i + 1
		sum := sha256.Sum256(enc)
		b := map[string]any{
			"Index":   idx,
			"Token":   "tok-" + strconv.Itoa(idx),
			"Hash":    base64.StdEncoding.EncodeToString(sum[:]),
			"BareURL": r.srvURL + "/blob/" + strconv.Itoa(idx),
		}
		if r.blobURL != nil {
			b["BareURL"] = r.blobURL(idx)
		}
		if r.blobToken != nil {
			b["Token"] = r.blobToken(idx)
		}
		out = append(out, b)
	}
	return out
}

func (r *xferDLRig) signManifestWith(t *testing.T, kr *crypto.Keyring) string {
	t.Helper()
	// Compute over Type-sorted thumbnails and 1..N sorted block hashes.
	type th struct {
		Type int
		Hash string
	}
	var thumbs []th
	for _, m := range r.thumbs {
		tm, _ := m["Type"].(int)
		hh, _ := m["Hash"].(string)
		thumbs = append(thumbs, th{Type: tm, Hash: hh})
	}
	sort.SliceStable(thumbs, func(i, j int) bool { return thumbs[i].Type < thumbs[j].Type })
	var input []byte
	for _, x := range thumbs {
		raw, err := base64.StdEncoding.DecodeString(x.Hash)
		if err != nil {
			t.Fatal(err)
		}
		input = append(input, raw...)
	}
	blocks := r.sortedBlocksCopy()
	sort.Slice(blocks, func(i, j int) bool { return blocks[i]["Index"].(int) < blocks[j]["Index"].(int) })
	for _, b := range blocks {
		raw, err := base64.StdEncoding.DecodeString(b["Hash"].(string))
		if err != nil {
			t.Fatal(err)
		}
		input = append(input, raw...)
	}
	sig, err := kr.SignDetached(input)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (r *xferDLRig) mount(t *testing.T, mux *http.ServeMux) {
	mux.HandleFunc("/core/v4/keys", func(rw http.ResponseWriter, r2 *http.Request) {
		r.keyCalls.Add(1)
		email := r2.URL.Query().Get("Email")
		r.mu.Lock()
		pub, ok := r.extKeys[email]
		r.mu.Unlock()
		if !ok {
			xferWriteJSON(rw, map[string]any{"Code": 1000, "Keys": []map[string]any{}})
			return
		}
		xferWriteJSON(rw, map[string]any{"Code": 1000, "Keys": []map[string]any{{"PublicKey": pub, "Flags": 3}}})
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files/df1/revisions/rev1", func(rw http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		from, _ := strconv.Atoi(q.Get("FromBlockIndex"))
		if from < 1 {
			from = 1
		}
		ps, _ := strconv.Atoi(q.Get("PageSize"))
		if ps <= 0 {
			ps = 20
		}
		var outBlocks []map[string]any
		if r.customBlocks != nil {
			outBlocks = r.customBlocks(from, ps)
		} else {
			all := r.sortedBlocksCopy()
			outBlocks = []map[string]any{}
			for _, b := range all {
				idx := b["Index"].(int)
				if ps == 1 {
					if idx == from {
						outBlocks = append(outBlocks, b)
						break
					}
					continue
				}
				if idx >= from {
					outBlocks = append(outBlocks, b)
					if len(outBlocks) >= ps {
						break
					}
				}
			}
		}
		thumbsOut := any([]map[string]any{})
		if from == 1 && r.thumbs != nil {
			thumbsOut = r.thumbs
		}
		r.mu.Lock()
		xattr := r.xattr
		r.mu.Unlock()
		rev := map[string]any{
			"ID": r.revRespID, "State": 1, "ManifestSignature": r.manifestSig,
			"SignatureEmail": r.signerEmail, "XAttr": xattr, "Thumbnails": thumbsOut,
			"Blocks": outBlocks,
		}
		xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": rev})
	})
	mux.HandleFunc("/blob/", func(rw http.ResponseWriter, req *http.Request) {
		r.blobHits.Add(1)
		idx, err := strconv.Atoi(req.URL.Path[len("/blob/"):])
		if err != nil || idx < 1 || idx > len(r.encBlocks) {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		if req.Header.Get("pm-storage-token") != "tok-"+strconv.Itoa(idx) {
			rw.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = rw.Write(r.encBlocks[idx-1])
	})
}

func (r *xferDLRig) node() *Node {
	return &Node{
		ShareID: r.w.shareID, VolumeID: "vol1", LinkID: "df1", Name: "data.bin",
		Type: NodeTypeFile, Size: r.link.Size, RevisionID: "rev1", kr: r.fileKR,
		passphrase: r.pass, link: r.link,
	}
}

func downloadRigAll(t *testing.T, c *Client, rig *xferDLRig, opts ...TransferOption) ([]byte, error) {
	t.Helper()
	rc, err := c.Download(context.Background(), rig.node(), opts...)
	if err != nil {
		if rc != nil {
			_ = rc.Close()
		}
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

func TestDownloadBlockToken404RefreshAndGuards(t *testing.T) {
	w := newWorld(t)

	t.Run("block index 2 token refresh uses 1-based FromBlockIndex and succeeds", func(t *testing.T) {
		rig := newXferDLRigChunks(t, w, [][]byte{[]byte("part-one-"), []byte("part-two")}, true)
		mux := http.NewServeMux()
		addAcctHandlers(t, w, mux)
		var refreshCalls atomic.Int32
		var sawFrom atomic.Value
		freshHits := new(atomic.Int32)
		origMountBlob := false
		_ = origMountBlob

		mux.HandleFunc("/drive/v2/volumes/vol1/files/df1/revisions/rev1", func(rw http.ResponseWriter, req *http.Request) {
			q := req.URL.Query()
			if q.Get("PageSize") == "1" {
				refreshCalls.Add(1)
				sawFrom.Store(q.Get("FromBlockIndex"))
				// Return fresh BareURL/token for refreshed block.
				all := rig.sortedBlocksCopy()
				idx := 0
				if v, ok := sawFrom.Load().(string); ok {
					_, _ = fmt.Sscanf(v, "%d", &idx)
				}
				b := all[idx-1]
				b["BareURL"] = rig.srvURL + "/fresh-block"
				b["Token"] = "tok-fresh"
				xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": map[string]any{
					"ID": "rev1", "Blocks": []map[string]any{b},
				}})
				return
			}
			// Delegate normal page to rig default via small helper: build manually.
			all := rig.sortedBlocksCopy()
			out := []map[string]any{}
			from, _ := strconv.Atoi(q.Get("FromBlockIndex"))
			for _, b := range all {
				if b["Index"].(int) >= from {
					out = append(out, b)
				}
			}
			xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": map[string]any{
				"ID": "rev1", "ManifestSignature": rig.manifestSig, "SignatureEmail": rig.signerEmail, "Blocks": out,
			}})
		})
		mux.HandleFunc("/blob/1", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(rig.encBlocks[0]) })
		mux.HandleFunc("/blob/2", func(rw http.ResponseWriter, r *http.Request) {
			if r.Header.Get("pm-storage-token") == "tok-fresh" {
				freshHits.Add(1)
			}
			rw.WriteHeader(http.StatusNotFound)
		})
		mux.HandleFunc("/fresh-block", func(rw http.ResponseWriter, r *http.Request) {
			if r.Header.Get("pm-storage-token") != "tok-fresh" {
				rw.WriteHeader(http.StatusForbidden)
				return
			}
			freshHits.Add(1)
			_, _ = rw.Write(rig.encBlocks[1])
		})
		srv := httptest.NewServer(mux)
		defer srv.Close()
		rig.setServerURL(srv.URL)
		c := xferNewClient(t, w, srv)

		got, err := downloadRigAll(t, c, rig)
		if err != nil || !bytes.Equal(got, rig.plainAll()) {
			t.Fatalf("download after token refresh = %q, err=%v", got, err)
		}
		if refreshCalls.Load() != 1 || sawFrom.Load() != "2" || freshHits.Load() != 1 {
			t.Fatalf("refresh calls=%d FromBlockIndex=%v freshHits=%d, want 1 / \"2\" / 1",
				refreshCalls.Load(), sawFrom.Load(), freshHits.Load())
		}
	})

	t.Run("refreshed metadata hash swap rejected", func(t *testing.T) {
		rig := newXferDLRig(t, w, []byte("abc"), false)
		mux := http.NewServeMux()
		addAcctHandlers(t, w, mux)
		mux.HandleFunc("/drive/v2/volumes/vol1/files/df1/revisions/rev1", func(rw http.ResponseWriter, req *http.Request) {
			if req.URL.Query().Get("PageSize") == "1" {
				xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": map[string]any{
					"ID": "rev1", "Blocks": []map[string]any{{
						"Index": 1, "BareURL": rig.srvURL + "/blob/1", "Token": "tok-new",
						"Hash": base64.StdEncoding.EncodeToString(make([]byte, 32)),
					}},
				}})
				return
			}
			out := rig.sortedBlocksCopy()
			if req.URL.Query().Get("FromBlockIndex") != "1" {
				out = []map[string]any{}
			}
			xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": map[string]any{
				"ID": "rev1", "ManifestSignature": rig.manifestSig, "SignatureEmail": rig.signerEmail,
				"Blocks": out,
			}})
		})
		blob1Hits := new(atomic.Int32)
		mux.HandleFunc("/blob/1", func(rw http.ResponseWriter, r *http.Request) { blob1Hits.Add(1); rw.WriteHeader(http.StatusNotFound) })
		srv := httptest.NewServer(mux)
		defer srv.Close()
		rig.setServerURL(srv.URL)
		c := xferNewClient(t, w, srv)
		if _, err := downloadRigAll(t, c, rig); err == nil {
			t.Fatal("expected hash swap refresh error")
		}
	})

	t.Run("persistent storage 404 bounded to one token refresh", func(t *testing.T) {
		rig := newXferDLRig(t, w, []byte("abc"), false)
		mux := http.NewServeMux()
		addAcctHandlers(t, w, mux)
		var singleGets atomic.Int32
		mux.HandleFunc("/drive/v2/volumes/vol1/files/df1/revisions/rev1", func(rw http.ResponseWriter, req *http.Request) {
			if req.URL.Query().Get("PageSize") == "1" {
				singleGets.Add(1)
				xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": map[string]any{
					"ID": "rev1", "Blocks": []map[string]any{{
						"Index": 1, "BareURL": rig.srvURL + "/blob/1", "Token": "tok-still-bad", "Hash": rig.sortedBlocksCopy()[0]["Hash"],
					}},
				}})
				return
			}
			out := rig.sortedBlocksCopy()
			if req.URL.Query().Get("FromBlockIndex") != "1" {
				out = []map[string]any{}
			}
			xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": map[string]any{
				"ID": "rev1", "ManifestSignature": rig.manifestSig, "SignatureEmail": rig.signerEmail,
				"Blocks": out,
			}})
		})
		blob1Hits := new(atomic.Int32)
		mux.HandleFunc("/blob/1", func(rw http.ResponseWriter, r *http.Request) { blob1Hits.Add(1); rw.WriteHeader(http.StatusNotFound) })
		srv := httptest.NewServer(mux)
		defer srv.Close()
		rig.setServerURL(srv.URL)
		c := xferNewClient(t, w, srv)
		_, err := downloadRigAll(t, c, rig)
		if err == nil {
			t.Fatal("expected persistent 404 error")
		}
		t.Logf("persistent 404 got err: %v blobHits=%d", err, rig.blobHits.Load())
		if singleGets.Load() != 1 {
			t.Fatalf("single-block refresh GETs = %d, want exactly 1", singleGets.Load())
		}
		if got := blob1Hits.Load(); got != 2 {
			t.Fatalf("blob fetch attempts = %d, want 2 (initial + 1 refresh retry)", got)
		}
	})
}

func TestDownloadXAttrProgressAndBlockCaps(t *testing.T) {
	w := newWorld(t)
	chunk1 := []byte("hello world, this is block one")
	chunk2 := []byte("second block contents")
	rig := newXferDLRigChunks(t, w, [][]byte{chunk1, chunk2}, true)

	makeXAttr := func(blockSizes []int64) string {
		xa := map[string]any{"Common": map[string]any{
			"Size": int64(len(chunk1) + len(chunk2)), "BlockSizes": blockSizes,
		}}
		raw, _ := json.Marshal(xa)
		arm, err := rig.fileKR.EncryptArmoredSigned(raw, nil, w.addrKR)
		if err != nil {
			t.Fatal(err)
		}
		return arm
	}
	rig.xattr = makeXAttr([]int64{int64(len(chunk1)), int64(len(chunk2))})

	mux := http.NewServeMux()
	addAcctHandlers(t, w, mux)
	rig.mount(t, mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rig.setServerURL(srv.URL)
	c := xferNewClient(t, w, srv)

	var totals []int64
	got, err := downloadRigAll(t, c, rig, WithProgress(func(done, total int64) { totals = append(totals, total) }))
	if err != nil || !bytes.Equal(got, rig.plainAll()) {
		t.Fatalf("download with XAttr: err=%v", err)
	}
	for _, tot := range totals {
		if tot != int64(len(chunk1)+len(chunk2)) {
			t.Fatalf("progress total = %d, want plaintext %d", tot, len(chunk1)+len(chunk2))
		}
	}

	// Undecryptable XAttr falls back gracefully: total = -1, download still succeeds.
	rig.xattr = "not-valid-pgp"
	var lastTotal int64 = 12345
	_, err = downloadRigAll(t, c, rig, WithProgress(func(done, total int64) { lastTotal = total }))
	if err != nil || lastTotal != -1 {
		t.Fatalf("undecryptable XAttr progress total = %d (err=%v), want -1 and success", lastTotal, err)
	}

	// Missing XAttr: total = -1 (never encrypted size).
	rig.xattr = ""
	rig.link.FileProperties.ActiveRevision.XAttr = ""
	lastTotal = 12345
	_, err = downloadRigAll(t, c, rig, WithProgress(func(done, total int64) { lastTotal = total }))
	if err != nil || lastTotal != -1 {
		t.Fatalf("no XAttr progress total = %d (err=%v), want -1", lastTotal, err)
	}

	// XAttr BlockSizes cap bounds decrypted plaintext: claim 100 bytes for a
	// ~29-byte first block? 100 > 29 so passes; claim 5 bytes -> 29-byte block exceeds cap and fails.
	rig.xattr = makeXAttr([]int64{5, 20})
	if _, err := downloadRigAll(t, c, rig); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("block exceeding XAttr BlockSizes cap must fail ErrCryptoVerification, got %v", err)
	}
}

func TestDownloadRevisionPaginationThumbnailsAndGuards(t *testing.T) {
	w := newWorld(t)
	// 25 small blocks -> 20 + 5 + terminating empty page at FromBlockIndex=26.
	chunks := make([][]byte, 25)
	for i := range chunks {
		chunks[i] = []byte(fmt.Sprintf("chunk-%02d-", i+1))
	}
	rig := newXferDLRigChunks(t, w, chunks, true)

	h1 := sha256.Sum256([]byte("thumb1"))
	h2 := sha256.Sum256([]byte("thumb2"))
	rig.thumbs = []map[string]any{
		{"Type": 2, "Hash": base64.StdEncoding.EncodeToString(h2[:])},
		{"Type": 1, "Hash": base64.StdEncoding.EncodeToString(h1[:])},
	}
	rig.manifestSig = rig.signManifestWith(t, w.addrKR)

	mux := http.NewServeMux()
	addAcctHandlers(t, w, mux)
	var mu sync.Mutex
	var requestedFrom []int
	mux.HandleFunc("/drive/v2/volumes/vol1/files/df1/revisions/rev1", func(rw http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		from, _ := strconv.Atoi(q.Get("FromBlockIndex"))
		ps, _ := strconv.Atoi(q.Get("PageSize"))
		mu.Lock()
		if ps == 20 {
			requestedFrom = append(requestedFrom, from)
		}
		mu.Unlock()
		out := []map[string]any{}
		if rig.customBlocks != nil {
			out = rig.customBlocks(from, ps)
		} else {
			all := rig.sortedBlocksCopy()
			for _, b := range all {
				if b["Index"].(int) >= from {
					out = append(out, b)
					if len(out) >= ps {
						break
					}
				}
			}
		}
		thumbsOut := []map[string]any{}
		if from == 1 {
			thumbsOut = rig.thumbs
		}
		xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": map[string]any{
			"ID": rig.revRespID, "ManifestSignature": rig.manifestSig, "SignatureEmail": rig.signerEmail,
			"Thumbnails": thumbsOut, "Blocks": out,
		}})
	})
	mux.HandleFunc("/blob/", func(rw http.ResponseWriter, req *http.Request) {
		idx, _ := strconv.Atoi(req.URL.Path[len("/blob/"):])
		_, _ = rw.Write(rig.encBlocks[idx-1])
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	rig.setServerURL(srv.URL)
	c := xferNewClient(t, w, srv)

	// Verify Thumbnails sorted by Type ascending and captured only on first page.
	listing, err := c.revisionBlocks(context.Background(), rig.node(), "rev1")
	if err != nil {
		t.Fatal(err)
	}
	if len(listing.thumbnailHashes) != 2 || listing.thumbnailHashes[0] != base64.StdEncoding.EncodeToString(h1[:]) || listing.thumbnailHashes[1] != base64.StdEncoding.EncodeToString(h2[:]) {
		t.Fatalf("sorted thumbnail hashes = %v", listing.thumbnailHashes)
	}

	got, err := downloadRigAll(t, c, rig)
	if err != nil || !bytes.Equal(got, rig.plainAll()) {
		t.Fatalf("paginated download: err=%v", err)
	}
	mu.Lock()
	// revisionBlocks direct call above added [1 21 26], download added [1 21 26] again.
	wantFrom := []int{1, 21, 26, 1, 21, 26}
	if fmt.Sprint(requestedFrom) != fmt.Sprint(wantFrom) {
		t.Fatalf("FromBlockIndex sequence = %v, want %v", requestedFrom, wantFrom)
	}
	mu.Unlock()

	// Revision ID mismatch rejected.
	rig.revRespID = "different-rev"
	if _, err := c.revisionBlocks(context.Background(), rig.node(), "rev1"); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("revision ID mismatch err = %v", err)
	}
	rig.revRespID = "rev1"

	// Non-advancing FromBlockIndex / index 0 rejected cleanly.
	rig.customBlocks = func(from, ps int) []map[string]any {
		return []map[string]any{{"Index": 0, "BareURL": "http://127.0.0.1/b", "Hash": "h", "Token": "t"}}
	}
	if _, err := c.revisionBlocks(context.Background(), rig.node(), "rev1"); err == nil {
		t.Fatal("non-advancing index 0 page must error")
	}

	// Repeated block index across pages rejected.
	rig.customBlocks = func(from, ps int) []map[string]any {
		return []map[string]any{{"Index": 1, "BareURL": "http://127.0.0.1/b", "Hash": "h", "Token": "t"}}
	}
	if _, err := c.revisionBlocks(context.Background(), rig.node(), "rev1"); err == nil {
		t.Fatal("repeated block index must error")
	}
	rig.customBlocks = nil

	// Non-contiguous gap (1 and 3) rejected.
	rig.customBlocks = func(from, ps int) []map[string]any {
		if from > 3 {
			return []map[string]any{}
		}
		return []map[string]any{
			{"Index": 1, "BareURL": "http://127.0.0.1/b1", "Hash": "h1", "Token": "t"},
			{"Index": 3, "BareURL": "http://127.0.0.1/b3", "Hash": "h3", "Token": "t"},
		}
	}
	if _, err := c.revisionBlocks(context.Background(), rig.node(), "rev1"); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("gap block indices err = %v", err)
	}
}

func TestClientBlockSemaphoreBoundsConcurrentDownloads(t *testing.T) {
	w := newWorld(t)
	chunks := make([][]byte, 8)
	for i := range chunks {
		chunks[i] = bytes.Repeat([]byte{byte('a' + i)}, 1024)
	}
	rig := newXferDLRigChunks(t, w, chunks, true)
	mux := http.NewServeMux()
	addAcctHandlers(t, w, mux)
	rig.mount(t, mux)
	var active atomic.Int32
	var maxSeen atomic.Int32
	mux.HandleFunc("/slow-blob/", func(rw http.ResponseWriter, req *http.Request) {
		cur := active.Add(1)
		for {
			m := maxSeen.Load()
			if cur <= m || maxSeen.CompareAndSwap(m, cur) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		active.Add(-1)
		idx, _ := strconv.Atoi(req.URL.Path[len("/slow-blob/"):])
		_, _ = rw.Write(rig.encBlocks[idx-1])
	})
	rig.blobURL = func(index int) string {
		return "http://placeholder/slow-blob/" + strconv.Itoa(index)
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	// Wrap blobURL with real srv.URL: set before requests (sortedBlocksCopy uses srvURL prefix only when blobURL nil).
	rig.blobURL = func(index int) string {
		return srv.URL + "/slow-blob/" + strconv.Itoa(index)
	}
	rig.setServerURL(srv.URL)

	c, err := New(context.Background(), xferAPIClient(srv), w.pass, WithBlockConcurrency(2))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for k := 0; k < 2; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := downloadRigAll(t, c, rig, WithParallelism(6))
			if err == nil && !bytes.Equal(got, rig.plainAll()) {
				err = errors.New("download content mismatch")
			}
			errCh <- err
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatal(err)
		}
	}
	if maxSeen.Load() > 2 {
		t.Fatalf("concurrent downloads exceeded client block concurrency 2: max=%d", maxSeen.Load())
	}
}
