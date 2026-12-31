package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Contraculto/hadron/crypto"
)

// fileFixture builds an encrypted file under the world root and returns the
// child Link map plus the encrypted block and the plaintext.
func fileFixture(t *testing.T, w *world, id string, plaintext []byte) (map[string]any, []byte) {
	t.Helper()
	nodePass := crypto.RandomPassphrase(32)
	_, nodeArmor, err := crypto.GenerateNodeKey("filenode", nodePass)
	if err != nil {
		t.Fatal(err)
	}
	// GenerateNodeKey returns a locked keyring; unlock it for signing.
	nodeKR, err := crypto.UnlockNodeKey(nodeArmor, nodePass)
	if err != nil {
		t.Fatal(err)
	}
	passMsg, err := w.rootKR.EncryptArmored(nodePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	passSig, err := w.addrKR.SignDetached(nodePass)
	if err != nil {
		t.Fatalf("passSig: %v", err)
	}
	nameMsg, err := w.rootKR.EncryptArmored([]byte("data.bin"), nil)
	if err != nil {
		t.Fatal(err)
	}

	sk, err := crypto.GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	ckp, err := sk.ArmorKeyPacketBase64(nodeKR)
	if err != nil {
		t.Fatal(err)
	}
	ckpSig, err := nodeKR.SignDetached(sk.Key)
	if err != nil {
		t.Fatal(err)
	}

	enc, err := sk.EncryptBlock(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(enc)
	plainSig, err := w.addrKR.SignDetached(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	encSig, err := nodeKR.EncryptArmored([]byte(plainSig), nil)
	if err != nil {
		t.Fatal(err)
	}

	return map[string]any{
		"LinkID": id, "ParentLinkID": w.rootID, "Type": NodeTypeFile, "State": 1,
		"Name": nameMsg, "Size": len(plaintext),
		"NodeKey": nodeArmor, "NodePassphrase": passMsg, "NodePassphraseSignature": passSig,
		"SignatureEmail": w.addrEmail,
		"FileProperties": map[string]any{
			"ContentKeyPacket":          ckp,
			"ContentKeyPacketSignature": ckpSig,
			"ActiveRevision":            map[string]any{"ID": "rev1", "Size": len(plaintext), "State": 1},
		},
		"_blockHash": base64.StdEncoding.EncodeToString(sum[:]),
		"_encSig":    encSig,
	}, enc
}

func TestDownloadRoundTrip(t *testing.T) {
	w := newWorld(t)
	plaintext := bytes.Repeat([]byte("proton-drive-"), 500)
	link, encData := fileFixture(t, w, "file1", plaintext)
	blockHash := link["_blockHash"].(string)
	encSig := link["_encSig"].(string)
	delete(link, "_blockHash")
	delete(link, "_encSig")

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "file1"))
	mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(link), true))
	manifestSig := manifestSigForHashes(t, w, blockHash)
	mux.HandleFunc("/drive/v2/volumes/vol1/files/file1/revisions/rev1", func(rw http.ResponseWriter, r *http.Request) {
		blocksOut := []map[string]any{}
		if r.URL.Query().Get("FromBlockIndex") != "2" {
			blocksOut = []map[string]any{{
				"Index": 1, "BareURL": srv.URL + "/blocks/file1/1",
				"Token": "blocktok1", "Hash": blockHash, "EncSignature": encSig,
			}}
		}
		resp, _ := json.Marshal(map[string]any{"Code": 1000, "Revision": map[string]any{
			"ID": "rev1", "State": 1, "Size": len(plaintext), "ManifestSignature": manifestSig, "SignatureEmail": w.addrEmail,
			"Blocks": blocksOut,
		}})
		_, _ = rw.Write(resp)
	})
	mux.HandleFunc("/blocks/file1/1", func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("pm-storage-token") != "blocktok1" {
			rw.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = rw.Write(encData)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.List(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Name != "data.bin" {
		t.Fatalf("nodes = %+v", nodes)
	}
	rc, err := c.Download(context.Background(), nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("downloaded bytes != uploaded plaintext")
	}
}

// TestDownloadPaginatesBlocks checks that a file with more blocks than one
// revision page (25 blocks) is downloaded whole, not truncated to page one.
func TestDownloadPaginatesBlocks(t *testing.T) {
	w := newWorld(t)
	const nblocks = revisionBlockPageSize + 2
	chunks := make([][]byte, nblocks)
	total := 0
	for i := range chunks {
		chunks[i] = bytes.Repeat([]byte{byte('a' + i%26)}, 128)
		total += len(chunks[i])
	}

	nodePass := crypto.RandomPassphrase(32)
	_, nodeArmor, err := crypto.GenerateNodeKey("filenode", nodePass)
	if err != nil {
		t.Fatal(err)
	}
	nodeKR, err := crypto.UnlockNodeKey(nodeArmor, nodePass)
	if err != nil {
		t.Fatal(err)
	}
	passMsg, err := w.rootKR.EncryptArmored(nodePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	passSig, err := w.addrKR.SignDetached(nodePass)
	if err != nil {
		t.Fatal(err)
	}
	nameMsg, err := w.rootKR.EncryptArmored([]byte("data.bin"), nil)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := crypto.GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	ckp, err := sk.ArmorKeyPacketBase64(nodeKR)
	if err != nil {
		t.Fatal(err)
	}
	ckpSig, err := nodeKR.SignDetached(sk.Key)
	if err != nil {
		t.Fatal(err)
	}

	var srv *httptest.Server
	encData := make(map[int][]byte, nblocks)
	var blocks []map[string]any
	for i, chunk := range chunks {
		enc, err := sk.EncryptBlock(chunk)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(enc)
		plainSig, err := w.addrKR.SignDetached(chunk)
		if err != nil {
			t.Fatal(err)
		}
		encSig, err := nodeKR.EncryptArmored([]byte(plainSig), nil)
		if err != nil {
			t.Fatal(err)
		}
		idx := i + 1
		encData[idx] = enc
		blocks = append(blocks, map[string]any{
			"Index": idx, "BareURL": "/blocks/file1/" + strconv.Itoa(idx),
			"Token": "blocktok" + strconv.Itoa(idx),
			"Hash":  base64.StdEncoding.EncodeToString(sum[:]), "EncSignature": encSig,
		})
	}
	link := map[string]any{
		"LinkID": "file1", "ParentLinkID": w.rootID, "Type": NodeTypeFile, "State": 1,
		"Name": nameMsg, "Size": total,
		"NodeKey": nodeArmor, "NodePassphrase": passMsg, "NodePassphraseSignature": passSig,
		"SignatureEmail": w.addrEmail,
		"FileProperties": map[string]any{
			"ContentKeyPacket":          ckp,
			"ContentKeyPacketSignature": ckpSig,
			"ActiveRevision":            map[string]any{"ID": "rev1", "Size": total, "State": 1},
		},
	}

	var requested []int
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "file1"))
	mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(link), true))
	blockHashes := make([]string, len(blocks))
	for i, b := range blocks {
		blockHashes[i] = b["Hash"].(string)
	}
	manifestSig := manifestSigForHashes(t, w, blockHashes...)
	mux.HandleFunc("/drive/v2/volumes/vol1/files/file1/revisions/rev1", func(rw http.ResponseWriter, r *http.Request) {
		from, _ := strconv.Atoi(r.URL.Query().Get("FromBlockIndex"))
		if r.URL.Query().Get("PageSize") != "20" {
			t.Errorf("PageSize = %s, want 20", r.URL.Query().Get("PageSize"))
		}
		requested = append(requested, from)
		start := from - 1
		if start < 0 {
			start = 0
		}
		if start > len(blocks) {
			start = len(blocks)
		}
		end := start + revisionBlockPageSize
		if end > len(blocks) {
			end = len(blocks)
		}
		pageOut := blocks[start:end]
		if len(pageOut) == 0 {
			pageOut = []map[string]any{}
		}
		resp, _ := json.Marshal(map[string]any{"Code": 1000, "Revision": map[string]any{
			"ID": "rev1", "State": 1, "Size": total, "Blocks": pageOut,
			"ManifestSignature": manifestSig, "SignatureEmail": w.addrEmail,
		}})
		_, _ = rw.Write(resp)
	})
	mux.HandleFunc("/blocks/file1/", func(rw http.ResponseWriter, r *http.Request) {
		id, err := strconv.Atoi(r.URL.Path[len("/blocks/file1/"):])
		if err != nil {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("pm-storage-token") != "blocktok"+strconv.Itoa(id) {
			rw.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = rw.Write(encData[id])
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()
	for _, b := range blocks {
		b["BareURL"] = srv.URL + b["BareURL"].(string)
	}

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.List(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := c.Download(context.Background(), nodes[0])
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Join(chunks, nil)
	if !bytes.Equal(got, want) {
		t.Fatalf("downloaded %d bytes, want %d", len(got), len(want))
	}
	if len(requested) != 3 || requested[0] != 1 || requested[1] != revisionBlockPageSize+1 || requested[2] != nblocks+1 {
		t.Fatalf("requested FromBlockIndex = %v, want [1 %d %d]", requested, revisionBlockPageSize+1, nblocks+1)
	}
}

func TestDownloadReportsProgress(t *testing.T) {
	w := newWorld(t)
	plaintext := bytes.Repeat([]byte("proton-drive-"), 500)
	link, encData := fileFixture(t, w, "file1", plaintext)
	blockHash := link["_blockHash"].(string)
	encSig := link["_encSig"].(string)
	delete(link, "_blockHash")
	delete(link, "_encSig")

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "file1"))
	mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(link), true))
	manifestSig := manifestSigForHashes(t, w, blockHash)
	mux.HandleFunc("/drive/v2/volumes/vol1/files/file1/revisions/rev1", func(rw http.ResponseWriter, r *http.Request) {
		blocksOut := []map[string]any{}
		if r.URL.Query().Get("FromBlockIndex") != "2" {
			blocksOut = []map[string]any{{
				"Index": 1, "BareURL": srv.URL + "/blocks/file1/1",
				"Token": "blocktok1", "Hash": blockHash, "EncSignature": encSig,
			}}
		}
		resp, _ := json.Marshal(map[string]any{"Code": 1000, "Revision": map[string]any{
			"ID": "rev1", "State": 1, "Size": len(plaintext), "ManifestSignature": manifestSig, "SignatureEmail": w.addrEmail,
			"Blocks": blocksOut,
		}})
		_, _ = rw.Write(resp)
	})
	mux.HandleFunc("/blocks/file1/1", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(encData) })
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, _ := c.Root(context.Background())
	nodes, _ := c.List(context.Background(), root)
	var progressCalls []int64
	rc, err := c.Download(context.Background(), nodes[0], WithProgress(func(done, total int64) {
		progressCalls = append(progressCalls, done)
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	if _, err := io.ReadAll(rc); err != nil {
		t.Fatal(err)
	}
	if len(progressCalls) == 0 {
		t.Fatal("expected progress calls")
	}
	last := progressCalls[len(progressCalls)-1]
	if last != int64(len(plaintext)) {
		t.Fatalf("final progress = %d, want %d", last, len(plaintext))
	}
}

func TestDownloadCancellation(t *testing.T) {
	w := newWorld(t)
	plaintext := bytes.Repeat([]byte("proton-drive-"), 500)
	link, encData := fileFixture(t, w, "file1", plaintext)
	blockHash := link["_blockHash"].(string)
	encSig := link["_encSig"].(string)
	delete(link, "_blockHash")
	delete(link, "_encSig")

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "file1"))
	mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(link), true))
	manifestSig := manifestSigForHashes(t, w, blockHash)
	mux.HandleFunc("/drive/v2/volumes/vol1/files/file1/revisions/rev1", func(rw http.ResponseWriter, r *http.Request) {
		blocksOut := []map[string]any{}
		if r.URL.Query().Get("FromBlockIndex") != "2" {
			blocksOut = []map[string]any{{
				"Index": 1, "BareURL": srv.URL + "/blocks/file1/1",
				"Token": "blocktok1", "Hash": blockHash, "EncSignature": encSig,
			}}
		}
		resp, _ := json.Marshal(map[string]any{"Code": 1000, "Revision": map[string]any{
			"ID": "rev1", "State": 1, "Size": len(plaintext), "ManifestSignature": manifestSig, "SignatureEmail": w.addrEmail,
			"Blocks": blocksOut,
		}})
		_, _ = rw.Write(resp)
	})
	mux.HandleFunc("/blocks/file1/1", func(rw http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		_, _ = rw.Write(encData)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, _ := c.Root(context.Background())
	nodes, _ := c.List(context.Background(), root)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Download(ctx, nodes[0])
	if err == nil {
		t.Fatal("expected cancellation error")
	}
}
