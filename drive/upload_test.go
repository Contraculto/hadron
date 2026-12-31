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
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

func TestUploadEmptyFile(t *testing.T) {
	w := newWorld(t)

	var blockReq map[string]any
	var commitReq map[string]any
	uploaded := map[string][]byte{}

	var srv *httptest.Server
	srv = w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"empty1","RevisionID":"rev1"}}`))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/files/empty1/revisions/rev1", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPut {
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&commitReq)
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
		mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&blockReq)
			list, _ := blockReq["BlockList"].([]any)
			if len(list) == 0 {
				// The live server refuses block-less uploads with exactly this.
				_, _ = rw.Write([]byte(`{"Code":2500,"Error":"Either one block or a thumbnail is required"}`))
				return
			}
			links := make([]map[string]any, len(list))
			for i := range list {
				links[i] = map[string]any{"Token": fmt.Sprintf("uptok%d", i+1), "BareURL": srv.URL + "/block-upload"}
			}
			resp, _ := json.Marshal(map[string]any{"Code": 1000, "UploadLinks": links})
			_, _ = rw.Write(resp)
		})
		mux.HandleFunc("/block-upload", func(rw http.ResponseWriter, r *http.Request) {
			tok := r.Header.Get("pm-storage-token")
			if tok == "" {
				rw.WriteHeader(http.StatusForbidden)
				return
			}
			if err := r.ParseMultipartForm(1 << 20); err != nil {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			f, _, err := r.FormFile("Block")
			if err != nil {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			defer func() { _ = f.Close() }()
			uploaded[tok], _ = io.ReadAll(f)
			rw.WriteHeader(http.StatusOK)
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	node, err := c.Upload(context.Background(), root, "empty.bin", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	if node.Size <= 0 || node.Name != "empty.bin" {
		t.Fatalf("node = %+v", node)
	}
	// Empty content still uploads one (encrypted, non-empty) block: the server
	// requires at least one block per revision.
	bl := blockReq["BlockList"].([]any)
	if len(bl) != 1 {
		t.Fatalf("expected 1 block for empty file, got %d", len(bl))
	}
	if body := uploaded["uptok1"]; len(body) == 0 {
		t.Fatal("the single empty-content block was not uploaded")
	}
	if _, ok := commitReq["BlockList"]; ok {
		t.Fatalf("commit must omit BlockList on v2: %v", commitReq["BlockList"])
	}
	if commitReq["ChecksumVerified"] != true {
		t.Fatalf("commit ChecksumVerified = %v, want true", commitReq["ChecksumVerified"])
	}
	if v, ok := commitReq["Photo"]; !ok || v != nil {
		t.Fatalf("commit Photo = %v (present=%v), want explicit null", v, ok)
	}
	if commitReq["ManifestSignature"] == "" || commitReq["XAttr"] == "" {
		t.Errorf("commit missing manifest signature or XAttr: %v", commitReq)
	}
}

func TestUploadChunkedRoundTrip(t *testing.T) {
	w := newWorld(t)
	// Force two 4 MiB blocks by making the plaintext one byte larger than
	// one block. This exercises the parallel upload path.
	plaintext := bytes.Repeat([]byte("x"), (4<<20)+1)

	var createReq map[string]any
	var blockReq map[string]any
	uploaded := map[string][]byte{}
	var commitReq map[string]any

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	list, detail := w.sharePayloads(t)
	mux.HandleFunc("/drive/shares", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(list) })
	mux.HandleFunc("/drive/shares/"+w.shareID, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = rw.Write(detail)
			return
		}
		rw.WriteHeader(http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/drive/shares/"+w.shareID+"/links/"+w.rootID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.rootLinkPayload(t)) })
	mux.HandleFunc("/drive/v2/volumes/vol1/links/", func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/verification") {
			_, _ = rw.Write(verificationPayload())
			return
		}
		rw.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&createReq)
		_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"newfile1","RevisionID":"newrev1"}}`))
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files/newfile1/revisions/newrev1", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&commitReq)
		_, _ = rw.Write([]byte(`{"Code":1000}`))
	})
	mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&blockReq)
		list := blockReq["BlockList"].([]any)
		links := make([]map[string]any, len(list))
		for i := range list {
			links[i] = map[string]any{
				"Token":   fmt.Sprintf("uptok%d", i+1),
				"BareURL": srv.URL + "/block-upload",
			}
		}
		resp, _ := json.Marshal(map[string]any{"Code": 1000, "UploadLinks": links})
		_, _ = rw.Write(resp)
	})
	mux.HandleFunc("/block-upload", func(rw http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("pm-storage-token")
		if tok == "" {
			rw.WriteHeader(http.StatusForbidden)
			return
		}
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		f, _, err := r.FormFile("Block")
		if err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		defer func() { _ = f.Close() }()
		uploaded[tok], _ = io.ReadAll(f)
		rw.WriteHeader(http.StatusOK)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	node, err := c.Upload(context.Background(), root, "chunks.bin", bytes.NewReader(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	if node.LinkID != "newfile1" || node.Name != "chunks.bin" {
		t.Fatalf("node = %+v", node)
	}

	bl := blockReq["BlockList"].([]any)
	if len(bl) != 2 {
		t.Fatalf("expected 2 blocks, got %d", len(bl))
	}
	if createReq["ParentLinkID"] != w.rootID {
		t.Errorf("create ParentLinkID = %v", createReq["ParentLinkID"])
	}
	if commitReq["ManifestSignature"] == "" || commitReq["XAttr"] == "" {
		t.Errorf("commit missing manifest signature or XAttr: %v", commitReq)
	}

	nodePass, err := w.rootKR.DecryptArmored(createReq["NodePassphrase"].(string))
	if err != nil {
		t.Fatal(err)
	}
	nodeKR, err := crypto.UnlockNodeKey(createReq["NodeKey"].(string), nodePass)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := nodeKR.SessionKeyFromPacket(createReq["ContentKeyPacket"].(string))
	if err != nil {
		t.Fatal(err)
	}

	var got []byte
	for i, raw := range bl {
		b := raw.(map[string]any)
		tok := fmt.Sprintf("uptok%d", i+1)
		enc, ok := uploaded[tok]
		if !ok {
			t.Fatalf("block %d not uploaded", i+1)
		}
		plain, err := sk.DecryptBlock(enc)
		if err != nil {
			t.Fatalf("decrypt block %d: %v", i+1, err)
		}
		wantSize := int64(4 << 20)
		if i == len(bl)-1 {
			wantSize = int64(len(plaintext)) - wantSize*int64(i)
		}
		if int64(len(plain)) != wantSize {
			t.Fatalf("block %d size = %d, want %d", i+1, len(plain), wantSize)
		}
		if _, hasHash := b["Hash"]; hasHash {
			t.Fatalf("v2 /drive/blocks must omit deprecated Hash: %+v", b)
		}
		if _, hasSize := b["Size"]; hasSize {
			t.Fatalf("v2 /drive/blocks must omit deprecated Size: %+v", b)
		}
		if b["EncSignature"] == "" || enc[0]&0x3f != 18 {
			t.Fatalf("block %d metadata missing or wrong (enc[0]=%x): %+v", i+1, enc[0], b)
		}
		verifier, ok := b["Verifier"].(map[string]any)
		if !ok || verifier["Token"] == "" {
			t.Fatalf("block %d missing verifier: %+v", i+1, b)
		}
		rawSig, err := nodeKR.DecryptArmored(b["EncSignature"].(string))
		if err != nil {
			t.Fatalf("decrypt block %d signature: %v", i+1, err)
		}
		if err := w.addrKR.VerifyDetachedRaw(plain, rawSig); err != nil {
			t.Fatalf("verify block %d signature: %v", i+1, err)
		}
		got = append(got, plain...)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("reassembled plaintext does not match original")
	}
	if _, ok := commitReq["BlockList"]; ok {
		t.Fatalf("commit must omit BlockList on v2: %v", commitReq)
	}
	if commitReq["ChecksumVerified"] != true {
		t.Fatalf("commit ChecksumVerified = %v, want true", commitReq["ChecksumVerified"])
	}
	manifestInput := make([]byte, 0, len(bl)*sha256.Size)
	for i := range bl {
		sum := sha256.Sum256(uploaded[fmt.Sprintf("uptok%d", i+1)])
		manifestInput = append(manifestInput, sum[:]...)
	}
	if err := w.addrKR.VerifyDetached(manifestInput, commitReq["ManifestSignature"].(string)); err != nil {
		t.Fatalf("manifest signature over block hashes invalid: %v", err)
	}
}

func TestUploadRoundTrip(t *testing.T) {
	w := newWorld(t)
	plaintext := []byte("hello proton drive, from go")

	var createReq map[string]any
	var blockReq map[string]any
	uploaded := map[string][]byte{}
	var commitReq map[string]any

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	list, detail := w.sharePayloads(t)
	mux.HandleFunc("/drive/shares", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(list) })
	mux.HandleFunc("/drive/shares/"+w.shareID, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = rw.Write(detail)
			return
		}
		rw.WriteHeader(http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/drive/shares/"+w.shareID+"/links/"+w.rootID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.rootLinkPayload(t)) })
	mux.HandleFunc("/drive/v2/volumes/vol1/links/", func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/verification") {
			_, _ = rw.Write(verificationPayload())
			return
		}
		rw.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&createReq)
		_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"newfile1","RevisionID":"newrev1"}}`))
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files/newfile1/revisions/newrev1", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&commitReq)
		_, _ = rw.Write([]byte(`{"Code":1000}`))
	})
	mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&blockReq)
		list := blockReq["BlockList"].([]any)
		links := make([]map[string]any, len(list))
		for i := range list {
			links[i] = map[string]any{
				"Token":   fmt.Sprintf("uptok%d", i+1),
				"BareURL": srv.URL + "/block-upload",
			}
		}
		resp, _ := json.Marshal(map[string]any{"Code": 1000, "UploadLinks": links})
		_, _ = rw.Write(resp)
	})
	mux.HandleFunc("/block-upload", func(rw http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("pm-storage-token")
		if tok == "" {
			rw.WriteHeader(http.StatusForbidden)
			return
		}
		if err := r.ParseMultipartForm(8 << 20); err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		f, _, err := r.FormFile("Block")
		if err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		defer func() { _ = f.Close() }()
		uploaded[tok], _ = io.ReadAll(f)
		rw.WriteHeader(http.StatusOK)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	node, err := c.Upload(context.Background(), root, "greeting.txt", bytes.NewReader(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	if node.LinkID != "newfile1" || node.Name != "greeting.txt" {
		t.Fatalf("node = %+v", node)
	}
	if createReq["ParentLinkID"] != w.rootID {
		t.Errorf("create ParentLinkID = %v", createReq["ParentLinkID"])
	}
	if createReq["SignatureAddress"] != w.addrEmail {
		t.Errorf("create SignatureAddress = %v", createReq["SignatureAddress"])
	}
	if commitReq["SignatureAddress"] != w.addrEmail {
		t.Errorf("commit SignatureAddress = %v", commitReq["SignatureAddress"])
	}
	if commitReq["ManifestSignature"] == "" || commitReq["XAttr"] == "" {
		t.Errorf("commit missing manifest signature or XAttr: %v", commitReq)
	}

	// Decrypt the uploaded block: recover node key via root keyring, then
	// session key, then block.
	nodePass, err := w.rootKR.DecryptArmored(createReq["NodePassphrase"].(string))
	if err != nil {
		t.Fatal(err)
	}
	nodeKR, err := crypto.UnlockNodeKey(createReq["NodeKey"].(string), nodePass)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := nodeKR.SessionKeyFromPacket(createReq["ContentKeyPacket"].(string))
	if err != nil {
		t.Fatal(err)
	}
	got, err := sk.DecryptBlock(uploaded["uptok1"])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatal("uploaded block does not decrypt to original plaintext")
	}

	bl := blockReq["BlockList"].([]any)
	if len(bl) != 1 {
		t.Fatalf("expected 1 block, got %d", len(bl))
	}
	b := bl[0].(map[string]any)
	verifier, ok := b["Verifier"].(map[string]any)
	if !ok || verifier["Token"] == "" {
		t.Fatalf("block missing verifier: %+v", b)
	}
	rawSig, err := nodeKR.DecryptArmored(b["EncSignature"].(string))
	if err != nil {
		t.Fatalf("decrypt block signature: %v", err)
	}
	if err := w.addrKR.VerifyDetachedRaw(got, rawSig); err != nil {
		t.Fatalf("verify block signature: %v", err)
	}

	if _, ok := commitReq["BlockList"]; ok {
		t.Fatalf("commit must omit BlockList on v2")
	}
	if commitReq["ChecksumVerified"] != true {
		t.Fatalf("commit ChecksumVerified = %v, want true", commitReq["ChecksumVerified"])
	}
}

func TestUploadReportsProgress(t *testing.T) {
	w := newWorld(t)
	plaintext := bytes.Repeat([]byte("x"), (4<<20)+1) // two blocks

	var blockReq map[string]any
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	list, detail := w.sharePayloads(t)
	mux.HandleFunc("/drive/shares", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(list) })
	mux.HandleFunc("/drive/shares/"+w.shareID, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = rw.Write(detail)
			return
		}
		rw.WriteHeader(http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/drive/shares/"+w.shareID+"/links/"+w.rootID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.rootLinkPayload(t)) })
	mux.HandleFunc("/drive/v2/volumes/vol1/links/", func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/verification") {
			_, _ = rw.Write(verificationPayload())
			return
		}
		rw.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"newfile1","RevisionID":"newrev1"}}`))
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files/newfile1/revisions/newrev1", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"Code":1000}`))
	})
	mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&blockReq)
		list := blockReq["BlockList"].([]any)
		links := make([]map[string]any, len(list))
		for i := range list {
			links[i] = map[string]any{
				"Token":   fmt.Sprintf("uptok%d", i+1),
				"BareURL": srv.URL + "/block-upload",
			}
		}
		resp, _ := json.Marshal(map[string]any{"Code": 1000, "UploadLinks": links})
		_, _ = rw.Write(resp)
	})
	mux.HandleFunc("/block-upload", func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	var progressCalls []int64
	var total int64
	_, err = c.Upload(context.Background(), root, "big.bin", bytes.NewReader(plaintext),
		WithProgress(func(done, tot int64) {
			progressCalls = append(progressCalls, done)
			total = tot
		}))
	if err != nil {
		t.Fatal(err)
	}
	if total != int64(len(plaintext)) {
		t.Fatalf("total = %d, want %d", total, len(plaintext))
	}
	if len(progressCalls) < 2 {
		t.Fatalf("expected multiple progress calls, got %d", len(progressCalls))
	}
	last := progressCalls[len(progressCalls)-1]
	if last != int64(len(plaintext)) {
		t.Fatalf("final progress = %d, want %d", last, len(plaintext))
	}
}

func TestUploadCancellation(t *testing.T) {
	w := newWorld(t)
	plaintext := bytes.Repeat([]byte("x"), (4<<20)+1)

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	list, detail := w.sharePayloads(t)
	mux.HandleFunc("/drive/shares", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(list) })
	mux.HandleFunc("/drive/shares/"+w.shareID, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = rw.Write(detail)
			return
		}
		rw.WriteHeader(http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/drive/shares/"+w.shareID+"/links/"+w.rootID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.rootLinkPayload(t)) })
	mux.HandleFunc("/drive/v2/volumes/vol1/links/", func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/verification") {
			_, _ = rw.Write(verificationPayload())
			return
		}
		rw.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"newfile1","RevisionID":"newrev1"}}`))
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files/newfile1/revisions/newrev1", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"Code":1000}`))
	})
	mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"Code":1000,"UploadLinks":[{"Token":"uptok1","BareURL":"` + srv.URL + `/block-upload"},{"Token":"uptok2","BareURL":"` + srv.URL + `/block-upload"}]}`))
	})
	mux.HandleFunc("/block-upload", func(rw http.ResponseWriter, r *http.Request) {
		time.Sleep(100 * time.Millisecond)
		rw.WriteHeader(http.StatusOK)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = c.Upload(ctx, root, "cancelled.bin", bytes.NewReader(plaintext))
	if err == nil {
		t.Fatal("expected cancellation error")
	}
}

func TestUploadStopsWorkersOnFirstError(t *testing.T) {
	w := newWorld(t)
	// Three 4 MiB blocks force more jobs than workers so we can observe whether
	// later jobs are skipped after the first failure.
	plaintext := bytes.Repeat([]byte("x"), (4<<20)*3+1)

	failed := make(chan struct{})
	done := make(chan struct{})
	var invoked []string
	var mu sync.Mutex
	record := func(name string) {
		mu.Lock()
		defer mu.Unlock()
		invoked = append(invoked, name)
	}
	wasInvoked := func(name string) bool {
		mu.Lock()
		defer mu.Unlock()
		for _, n := range invoked {
			if n == name {
				return true
			}
		}
		return false
	}

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	list, detail := w.sharePayloads(t)
	mux.HandleFunc("/drive/shares", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(list) })
	mux.HandleFunc("/drive/shares/"+w.shareID, func(rw http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = rw.Write(detail)
			return
		}
		rw.WriteHeader(http.StatusMethodNotAllowed)
	})
	mux.HandleFunc("/drive/shares/"+w.shareID+"/links/"+w.rootID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.rootLinkPayload(t)) })
	mux.HandleFunc("/drive/v2/volumes/vol1/links/", func(rw http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/verification") {
			_, _ = rw.Write(verificationPayload())
			return
		}
		rw.WriteHeader(http.StatusNotFound)
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"newfile1","RevisionID":"newrev1"}}`))
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/files/newfile1/revisions/newrev1", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"Code":1000}`))
	})
	mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
		links := []map[string]any{
			{"Token": "uptok0", "BareURL": srv.URL + "/block0"},
			{"Token": "uptok1", "BareURL": srv.URL + "/block1"},
			{"Token": "uptok2", "BareURL": srv.URL + "/block2"},
		}
		resp, _ := json.Marshal(map[string]any{"Code": 1000, "UploadLinks": links})
		_, _ = rw.Write(resp)
	})
	mux.HandleFunc("/block0", func(rw http.ResponseWriter, r *http.Request) {
		record("block0")
		<-done
		rw.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/block1", func(rw http.ResponseWriter, r *http.Request) {
		record("block1")
		close(failed)
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = rw.Write([]byte(`{"Code":2001,"Error":"unprocessable"}`))
	})
	mux.HandleFunc("/block2", func(rw http.ResponseWriter, r *http.Request) {
		record("block2")
		rw.WriteHeader(http.StatusOK)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		<-failed
		close(done)
	}()

	_, err = c.Upload(context.Background(), root, "stop.bin", bytes.NewReader(plaintext), WithParallelism(2))
	if err == nil {
		t.Fatal("expected error from failed block upload")
	}

	if wasInvoked("block2") {
		t.Fatalf("block2 handler was invoked after first error; invoked=%v", invoked)
	}
}

// roundTripFunc stubs the transport so block uploads can be failed without a
// server.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func stubBlockClient(rt roundTripFunc) *Client {
	return &Client{api: api.New(api.Config{
		BaseURL: "http://127.0.0.1", AppVersion: "test",
		HTTPClient: &http.Client{Transport: rt},
	})}
}

func blockFixture() ([]*block, []uploadLink) {
	return []*block{{index: 1, plain: []byte("hello"), enc: []byte("encrypted-block"), token: "uptok1"}},
		[]uploadLink{{Token: "uptok1", BareURL: "http://127.0.0.1/block-upload"}}
}

// Block uploads are the one POST that is safe to replay — the bytes are
// content-addressed under the same upload token — so uploadBlocks retries
// transport errors itself now that the api client no longer does.
func TestUploadBlocksRetriesTransportError(t *testing.T) {
	reset := errors.New("connection reset")
	ok := func() (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader(""))}, nil
	}
	tests := []struct {
		name      string
		rt        func(call int32) (*http.Response, error)
		wantErr   bool
		wantCalls int32
	}{
		{"lost response then success", func(call int32) (*http.Response, error) {
			if call == 1 {
				return nil, reset
			}
			return ok()
		}, false, 2},
		{"persistent transport error gives up", func(call int32) (*http.Response, error) {
			return nil, reset
		}, true, 3},
		{"API error is not retried", func(call int32) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusUnprocessableEntity, Header: http.Header{},
				Body: io.NopCloser(strings.NewReader(`{"Code":2001,"Error":"unprocessable"}`))}, nil
		}, true, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var calls int32
			c := stubBlockClient(func(r *http.Request) (*http.Response, error) {
				return tt.rt(atomic.AddInt32(&calls, 1))
			})
			blocks, links := blockFixture()
			err := c.uploadBlocks(context.Background(), "v", "l", "r", blocks, links,
				int64(len(blocks[0].plain)), transferOptions{parallelism: 1})
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if got := atomic.LoadInt32(&calls); got != tt.wantCalls {
				t.Fatalf("attempts = %d, want %d", got, tt.wantCalls)
			}
		})
	}
}

func TestUploadBlocksRetryRespectsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var calls int32
	c := stubBlockClient(func(r *http.Request) (*http.Response, error) {
		atomic.AddInt32(&calls, 1)
		cancel() // the attempt fails and the job is cancelled before the backoff ends
		return nil, errors.New("connection reset")
	})
	blocks, links := blockFixture()
	err := c.uploadBlocks(ctx, "v", "l", "r", blocks, links, int64(len(blocks[0].plain)), transferOptions{parallelism: 1})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("attempts = %d, want 1 (cancellation interrupts the backoff)", got)
	}
}

// draftRecoveryServer builds a server whose first create-file POST fails with
// 2500, whose checkAvailableHashes endpoint reports one pending draft with the
// caller's ClientUID, and which records verified delete_multiple calls.
// secondPostFails controls whether the retry also fails.
func draftRecoveryServer(t *testing.T, w *world, draftHash string, secondPostFails bool) (*httptest.Server, *int, *int) {
	t.Helper()
	posts, deletes := new(int), new(int)
	var srv *httptest.Server
	srv = w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
			*posts++
			if *posts == 1 || secondPostFails {
				rw.WriteHeader(http.StatusConflict)
				_, _ = rw.Write([]byte(`{"Code":2500,"Error":"a draft with this name already exists"}`))
				return
			}
			_, _ = rw.Write([]byte(`{"Code":1000,"File":{"ID":"f1","RevisionID":"r1"}}`))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/links/", func(rw http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/verification") {
				_, _ = rw.Write(verificationPayload())
				return
			}
			if !strings.HasSuffix(r.URL.Path, "/checkAvailableHashes") {
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			var req struct {
				Hashes    []string
				ClientUID []string
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			var pending []map[string]any
			if draftHash != "" && len(req.ClientUID) > 0 {
				pending = append(pending, map[string]any{
					"Hash": draftHash, "LinkID": "draft1", "RevisionID": "drev1", "ClientUID": req.ClientUID[0],
				})
			}
			resp, _ := json.Marshal(map[string]any{
				"Code": 1000, "AvailableHashes": []string{}, "PendingHashes": pending,
			})
			_, _ = rw.Write(resp)
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/delete_multiple", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var body struct{ LinkIDs []string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			if len(body.LinkIDs) != 1 || body.LinkIDs[0] != "draft1" {
				t.Errorf("delete_multiple LinkIDs = %v, want [draft1]", body.LinkIDs)
			}
			*deletes++
			_, _ = rw.Write([]byte(`{"Code":1000,"Responses":[{"LinkID":"draft1","Response":{"Code":1000}}]}`))
		})
		mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
			var req struct{ BlockList []json.RawMessage }
			_ = json.NewDecoder(r.Body).Decode(&req)
			links := make([]map[string]any, len(req.BlockList))
			for i := range req.BlockList {
				links[i] = map[string]any{"Token": fmt.Sprintf("uptok%d", i+1), "BareURL": srv.URL + "/block-upload"}
			}
			resp, _ := json.Marshal(map[string]any{"Code": 1000, "UploadLinks": links})
			_, _ = rw.Write(resp)
		})
		mux.HandleFunc("/block-upload", func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusOK)
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/files/f1/revisions/r1", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
	})
	return srv, posts, deletes
}

func TestUploadRecoversStaleDraft(t *testing.T) {
	w := newWorld(t)
	hash := crypto.NameHash("notes.txt", w.rootHashKey)
	srv, posts, deletes := draftRecoveryServer(t, w, hash, false)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	node, err := c.Upload(context.Background(), root, "notes.txt", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	if node.LinkID != "f1" {
		t.Fatalf("node = %+v", node)
	}
	if *posts != 2 || *deletes != 1 {
		t.Fatalf("posts = %d, deletes = %d, want 2 and 1", *posts, *deletes)
	}
}

func TestUploadDraftRecoveryNoMatchingDraft(t *testing.T) {
	w := newWorld(t)
	srv, posts, deletes := draftRecoveryServer(t, w, "", false)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Upload(context.Background(), root, "notes.txt", bytes.NewReader(nil))
	if err == nil {
		t.Fatal("expected error")
	}
	if *posts != 1 || *deletes != 0 {
		t.Fatalf("posts = %d, deletes = %d, want 1 and 0", *posts, *deletes)
	}
}

func TestUploadDraftRecoveryRetryAlsoFails(t *testing.T) {
	w := newWorld(t)
	hash := crypto.NameHash("notes.txt", w.rootHashKey)
	srv, posts, deletes := draftRecoveryServer(t, w, hash, true)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Upload(context.Background(), root, "notes.txt", bytes.NewReader(nil))
	if err == nil {
		t.Fatal("expected error")
	}
	if *posts != 2 || *deletes != 1 {
		t.Fatalf("posts = %d, deletes = %d, want 2 and 1 (exactly one retry)", *posts, *deletes)
	}
}

// TestUploadRevisionRoundTrip: overwrite uploads blocks into a NEW revision
// of the SAME link, reusing the existing content session key.
func TestUploadRevisionRoundTrip(t *testing.T) {
	w := newWorld(t)
	plaintext := []byte("new contents")

	// Build the existing file's node material: node key + session key + CKP.
	filePass := crypto.RandomPassphrase(32)
	_, fileArmor, err := crypto.GenerateNodeKey("", filePass)
	if err != nil {
		t.Fatal(err)
	}
	fileKR, err := crypto.UnlockNodeKey(fileArmor, filePass)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := crypto.GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	ckp, err := sk.ArmorKeyPacketBase64(fileKR)
	if err != nil {
		t.Fatal(err)
	}

	var revisionCreated bool
	var blockReq map[string]any
	var commitReq map[string]any
	var createRevReq map[string]any
	uploadedBlocks := map[string][]byte{}
	var upMu sync.Mutex
	var srv *httptest.Server
	srv = w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/files/file1/revisions", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			revisionCreated = true
			_ = json.NewDecoder(r.Body).Decode(&createRevReq)
			_, _ = rw.Write([]byte(`{"Code":1000,"Revision":{"ID":"rev2"}}`))
		})
		mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&blockReq)
			list := blockReq["BlockList"].([]any)
			links := make([]map[string]any, len(list))
			for i := range list {
				links[i] = map[string]any{"Index": i + 1, "Token": fmt.Sprintf("rtok%d", i+1), "BareURL": srv.URL + "/block-upload"}
			}
			resp, _ := json.Marshal(map[string]any{"Code": 1000, "UploadLinks": links})
			_, _ = rw.Write(resp)
		})
		mux.HandleFunc("/block-upload", func(rw http.ResponseWriter, r *http.Request) {
			tok := r.Header.Get("pm-storage-token")
			if err := r.ParseMultipartForm(8 << 20); err != nil {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			fh, _, err := r.FormFile("Block")
			if err != nil {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			defer func() { _ = fh.Close() }()
			data, _ := io.ReadAll(fh)
			upMu.Lock()
			uploadedBlocks[tok] = data
			upMu.Unlock()
			rw.WriteHeader(http.StatusOK)
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/files/file1/revisions/rev2", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				from := 1
				if v := r.URL.Query().Get("FromBlockIndex"); v != "" {
					_, _ = fmt.Sscanf(v, "%d", &from)
				}
				manifestSig, _ := commitReq["ManifestSignature"].(string)
				var blocksOut []map[string]any
				upMu.Lock()
				enc1 := uploadedBlocks["rtok1"]
				upMu.Unlock()
				if from <= 1 && enc1 != nil {
					sum := sha256.Sum256(enc1)
					blocksOut = []map[string]any{{
						"Index": 1, "BareURL": srv.URL + "/rev2-block", "Token": "rtok1",
						"Hash": base64.StdEncoding.EncodeToString(sum[:]),
					}}
				} else {
					blocksOut = []map[string]any{}
				}
				resp, _ := json.Marshal(map[string]any{"Code": 1000, "Revision": map[string]any{
					"ID": "rev2", "State": 1, "ManifestSignature": manifestSig, "SignatureEmail": w.addrEmail,
					"XAttr":  commitReq["XAttr"],
					"Blocks": blocksOut,
				}})
				_, _ = rw.Write(resp)
				return
			}
			if r.Method != http.MethodPut {
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&commitReq)
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
		mux.HandleFunc("/rev2-block", func(rw http.ResponseWriter, r *http.Request) {
			upMu.Lock()
			data := uploadedBlocks[r.Header.Get("pm-storage-token")]
			upMu.Unlock()
			_, _ = rw.Write(data)
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	existing := &Node{
		ShareID: w.shareID, VolumeID: "vol1", LinkID: "file1", Name: "doc.txt", Type: NodeTypeFile,
		RevisionID: "rev1", MIMEType: "text/plain",
		kr: fileKR,
		link: &api.Link{LinkID: "file1", FileProperties: &api.FileProperties{
			ContentKeyPacket: ckp,
			ActiveRevision:   api.RevisionMetadata{ID: "rev1", State: 1},
		}},
	}
	node, err := c.UploadRevision(context.Background(), existing, bytes.NewReader(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	if node.LinkID != "file1" {
		t.Fatalf("link ID changed: %+v", node)
	}
	if node.Size <= int64(len(plaintext)) {
		t.Fatalf("encrypted node size = %d, want > plaintext %d", node.Size, len(plaintext))
	}
	if !revisionCreated {
		t.Error("revision-create endpoint was not called")
	}
	if blockReq["LinkID"] != "file1" || blockReq["RevisionID"] != "rev2" {
		t.Errorf("block req = %v", blockReq)
	}
	if commitReq["ManifestSignature"] == "" || commitReq["XAttr"] == "" {
		t.Errorf("commit = %v", commitReq)
	}
	bl := blockReq["BlockList"].([]any)
	if len(bl) != 1 {
		t.Fatalf("expected 1 block, got %d", len(bl))
	}
	b := bl[0].(map[string]any)
	verifier, ok := b["Verifier"].(map[string]any)
	if !ok || verifier["Token"] == "" {
		t.Fatalf("block missing verifier: %+v", b)
	}
	if _, ok := commitReq["BlockList"]; ok {
		t.Fatalf("commit must omit BlockList on v2")
	}
	if commitReq["ChecksumVerified"] != true {
		t.Fatalf("commit ChecksumVerified = %v, want true", commitReq["ChecksumVerified"])
	}
	if createRevReq["CurrentRevisionID"] != "rev1" {
		t.Errorf("CurrentRevisionID = %v, want rev1", createRevReq["CurrentRevisionID"])
	}
	if uid, ok := createRevReq["ClientUID"].(string); !ok || uid == "" {
		t.Errorf("ClientUID = %v, want non-empty string", createRevReq["ClientUID"])
	}
	if node.RevisionID != "rev2" || node.link == nil || node.link.FileProperties.ActiveRevision.ID != "rev2" {
		t.Fatalf("returned node stale revision: %+v", node)
	}
	if existing.RevisionID != "rev2" || existing.link.FileProperties.ActiveRevision.ID != "rev2" {
		t.Fatalf("input node stale revision: %+v", existing)
	}

	// Downloading the returned node must fetch rev2 (the new content), not rev1.
	rc, err := c.Download(context.Background(), node)
	if err != nil {
		t.Fatalf("Download of UploadRevision result: %v", err)
	}
	defer func() { _ = rc.Close() }()
	got, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("downloaded %q, want %q", got, plaintext)
	}
}

// TestUploadRevisionRequiresListedNode: a bare node without the raw link
// record cannot be revision-overwritten (Upload now populates .link).
func TestUploadRevisionRequiresListedNode(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, nil)
	defer srv.Close()
	c := w.newClient(t, srv)
	bare := &Node{ShareID: w.shareID, LinkID: "file1", Type: NodeTypeFile}
	if _, err := c.UploadRevision(context.Background(), bare, bytes.NewReader(nil)); err == nil {
		t.Fatal("expected error for node without link record")
	}
}

// TestUploadSpillsLargeFileToSpoolFile forces the in-memory block budget to
// zero so every block spills to disk, and checks the upload still round-trips
// and removes its spool file.
func TestUploadSpillsLargeFileToSpoolFile(t *testing.T) {
	old := blockMemoryBudget
	blockMemoryBudget = 0
	defer func() { blockMemoryBudget = old }()

	plaintext := bytes.Repeat([]byte("0123456789abcdef"), 300_000) // ~4.8 MB → 2 blocks
	w := newWorld(t)
	var srv *httptest.Server
	srv = w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
			var req api.BlockUploadReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			links := make([]map[string]any, len(req.BlockList))
			for i := range req.BlockList {
				links[i] = map[string]any{
					"Token":   fmt.Sprintf("uptok%d", i+1),
					"BareURL": srv.URL + "/block-upload",
				}
			}
			resp, _ := json.Marshal(map[string]any{"Code": 1000, "UploadLinks": links})
			_, _ = rw.Write(resp)
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/files/newfile1/revisions/rev1", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPut {
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
		mux.HandleFunc("/block-upload", func(rw http.ResponseWriter, r *http.Request) {
			if err := r.ParseMultipartForm(8 << 20); err != nil {
				t.Errorf("multipart parse: %v", err)
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			if _, _, err := r.FormFile("Block"); err != nil {
				t.Errorf("form file: %v", err)
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			rw.WriteHeader(http.StatusOK)
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	node, err := c.Upload(context.Background(), root, "big.bin", bytes.NewReader(plaintext), WithSpoolDir(dir))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if node.Size <= int64(len(plaintext)) {
		t.Fatalf("encrypted size = %d, want > %d", node.Size, len(plaintext))
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Fatalf("spool file left behind: %v", entries)
	}
}
