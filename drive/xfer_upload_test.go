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
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

func xferPacketVersions(t *testing.T, armoredText string) ([]int, []int) {
	t.Helper()
	block, err := armor.Decode(strings.NewReader(armoredText))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(block.Body)
	if err != nil {
		t.Fatal(err)
	}
	pr := packet.NewReader(bytes.NewReader(raw))
	var pkesk, seipd []int
	for {
		p, err := pr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		switch pk := p.(type) {
		case *packet.EncryptedKey:
			pkesk = append(pkesk, pk.Version)
		case *packet.SymmetricallyEncrypted:
			seipd = append(seipd, pk.Version)
			// Do not call pr.Next() past an unconsumed SEIPD stream.
			return pkesk, seipd
		}
	}
	return pkesk, seipd
}

func assertSEBlock(t *testing.T, raw []byte, wantVersion int) *packet.SymmetricallyEncrypted {
	t.Helper()
	p, err := packet.Read(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	se, ok := p.(*packet.SymmetricallyEncrypted)
	if !ok {
		t.Fatalf("first block packet = %T, want *packet.SymmetricallyEncrypted", p)
	}
	if se.Version != wantVersion {
		t.Fatalf("SEIPD version = %d, want %d", se.Version, wantVersion)
	}
	return se
}

// xferUpStore is a stateful mock for v2 upload routes and v2 download routes.
type xferUpStore struct {
	w   *world
	srv *httptest.Server

	mu             sync.Mutex
	cipherByToken  map[string][]byte
	revToTokens    map[string]map[int]string // revID -> blockIndex -> upload token
	commits        map[string]map[string]any
	createBodies   []map[string]any
	revCreateBody  []map[string]any
	deletedRevURLs []string
	deletedNodes   [][]string
	committedB64   map[string]string // linkID -> last committed revision ID
	seq            int

	// Extra test hooks (set before requests).
	createDraftHook func(call int, m map[string]any, rw http.ResponseWriter) bool
	createRevHook   func(call int, m map[string]any, rw http.ResponseWriter) bool
	deleteRevHook   func(path string, rw http.ResponseWriter) bool
	blocksHook      func(call int, blockCount int, rw http.ResponseWriter) bool
}

func newXferUpStore(t *testing.T, w *world, extra func(mux *http.ServeMux)) *xferUpStore {
	t.Helper()
	st := &xferUpStore{
		w: w, cipherByToken: map[string][]byte{}, revToTokens: map[string]map[int]string{},
		commits: map[string]map[string]any{}, committedB64: map[string]string{},
	}
	list, detail := w.sharePayloads(t)
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	mux.HandleFunc("/drive/v2/shares/my-files", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(coreMyFilesPayload(t, w)) })
	mux.HandleFunc("/drive/shares", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(list) })
	mux.HandleFunc("/drive/shares/"+w.shareID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(detail) })
	mux.HandleFunc("/drive/shares/"+w.shareID+"/links/"+w.rootID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.rootLinkPayload(t)) })

	mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		st.mu.Lock()
		st.createBodies = append(st.createBodies, m)
		call := len(st.createBodies)
		st.seq++
		seq := st.seq
		st.mu.Unlock()
		if st.createDraftHook != nil && st.createDraftHook(call, m, rw) {
			return
		}
		xferWriteJSON(rw, map[string]any{"Code": 1000, "File": map[string]any{
			"ID": fmt.Sprintf("newf%d", seq), "RevisionID": fmt.Sprintf("newr%d", seq),
		}})
	})
	mux.HandleFunc("/drive/v2/volumes/", func(rw http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if r.Method == http.MethodGet && strings.HasSuffix(path, "/verification") {
			_, _ = rw.Write(verificationPayload())
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(path, "/checkAvailableHashes") {
			xferWriteJSON(rw, map[string]any{"Code": 1000, "AvailableHashes": []string{}, "PendingHashes": []any{}})
			return
		}
		if r.Method == http.MethodPost && path == "/drive/v2/volumes/vol1/delete_multiple" {
			var body struct{ LinkIDs []string }
			_ = json.NewDecoder(r.Body).Decode(&body)
			st.mu.Lock()
			st.deletedNodes = append(st.deletedNodes, body.LinkIDs)
			st.mu.Unlock()
			resp := []map[string]any{}
			for _, id := range body.LinkIDs {
				resp = append(resp, map[string]any{"LinkID": id, "Response": map[string]any{"Code": 1000}})
			}
			xferWriteJSON(rw, map[string]any{"Code": 1000, "Responses": resp})
			return
		}
		if r.Method == http.MethodPost && strings.HasSuffix(path, "/revisions") {
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			st.mu.Lock()
			st.revCreateBody = append(st.revCreateBody, m)
			call := len(st.revCreateBody)
			st.seq++
			seq := st.seq
			st.mu.Unlock()
			if st.createRevHook != nil && st.createRevHook(call, m, rw) {
				return
			}
			xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": map[string]any{"ID": fmt.Sprintf("rev%d", seq)}})
			return
		}
		if idx := strings.Index(path, "/revisions/"); idx >= 0 {
			revID := path[idx+len("/revisions/"):]
			switch r.Method {
			case http.MethodPut:
				var m map[string]any
				_ = json.NewDecoder(r.Body).Decode(&m)
				st.mu.Lock()
				st.commits[revID] = m
				st.mu.Unlock()
				xferWriteJSON(rw, map[string]any{"Code": 1000})
			case http.MethodDelete:
				st.mu.Lock()
				st.deletedRevURLs = append(st.deletedRevURLs, path)
				st.mu.Unlock()
				if st.deleteRevHook != nil && st.deleteRevHook(path, rw) {
					return
				}
				xferWriteJSON(rw, map[string]any{"Code": 1000})
			case http.MethodGet:
				st.serveRevision(rw, r, revID)
			default:
				rw.WriteHeader(http.StatusMethodNotAllowed)
			}
			return
		}
		rw.WriteHeader(http.StatusNotFound)
	})
	blocksCalls := 0
	mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
		blocksCalls++
		call := blocksCalls
		var body struct {
			RevisionID string
			LinkID     string
			BlockList  []struct {
				Index        int
				EncSignature string
				Verifier     struct{ Token string }
			}
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		st.mu.Lock()
		_ = call
		if st.revToTokens[body.RevisionID] == nil {
			st.revToTokens[body.RevisionID] = map[int]string{}
		}
		toks := st.revToTokens[body.RevisionID]
		links := make([]map[string]any, 0, len(body.BlockList))
		// Return UploadLinks in reversed order with Index to verify by-Index mapping.
		for i := len(body.BlockList) - 1; i >= 0; i-- {
			idx := body.BlockList[i].Index
			st.seq++
			tok := fmt.Sprintf("utok-%d-%d", st.seq, idx)
			toks[idx] = tok
			links = append(links, map[string]any{
				"Index": idx, "Token": tok, "BareURL": st.srv.URL + "/up/" + tok,
			})
		}
		st.mu.Unlock()
		if st.blocksHook != nil && st.blocksHook(call, len(body.BlockList), rw) {
			return
		}
		xferWriteJSON(rw, map[string]any{"Code": 1000, "UploadLinks": links})
	})
	mux.HandleFunc("/up/", func(rw http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.URL.Path, "/up/")
		if r.Header.Get("pm-storage-token") != tok {
			rw.WriteHeader(http.StatusForbidden)
			return
		}
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		fh, _, err := r.FormFile("Block")
		if err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		data, _ := io.ReadAll(fh)
		_ = fh.Close()
		st.mu.Lock()
		st.cipherByToken[tok] = data
		st.mu.Unlock()
		rw.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/dl/", func(rw http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.URL.Path, "/dl/")
		if r.Header.Get("pm-storage-token") != "dl-"+tok {
			rw.WriteHeader(http.StatusForbidden)
			return
		}
		st.mu.Lock()
		data := st.cipherByToken[tok]
		st.mu.Unlock()
		if data == nil {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = rw.Write(data)
	})
	if extra != nil {
		extra(mux)
	}
	st.srv = httptest.NewServer(mux)
	return st
}

func (st *xferUpStore) serveRevision(rw http.ResponseWriter, r *http.Request, revID string) {
	q := r.URL.Query()
	from, _ := strconv.Atoi(q.Get("FromBlockIndex"))
	if from < 1 {
		from = 1
	}
	ps, _ := strconv.Atoi(q.Get("PageSize"))
	if ps <= 0 {
		ps = 20
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	commit := st.commits[revID]
	out := []map[string]any{}
	if commit != nil {
		toks := st.revToTokens[revID]
		idxs := make([]int, 0, len(toks))
		for k := range toks {
			idxs = append(idxs, k)
		}
		sort.Ints(idxs)
		for _, k := range idxs {
			if k < from {
				continue
			}
			enc := st.cipherByToken[toks[k]]
			sum := sha256.Sum256(enc)
			out = append(out, map[string]any{
				"Index": k, "BareURL": st.srv.URL + "/dl/" + toks[k],
				"Token": "dl-" + toks[k], "Hash": base64.StdEncoding.EncodeToString(sum[:]),
			})
			if len(out) >= ps {
				break
			}
		}
	}
	var manifestSig, sigAddr, xattr any
	if commit != nil {
		manifestSig = commit["ManifestSignature"]
		sigAddr = commit["SignatureAddress"]
		xattr = commit["XAttr"]
	}
	rev := map[string]any{
		"ID": revID, "State": 1, "Blocks": out,
		"ManifestSignature": manifestSig, "SignatureEmail": sigAddr, "XAttr": xattr,
	}
	xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": rev})
}

func TestUploadV15AEADAndUploadRevisionRoundTrips(t *testing.T) {
	w := newWorld(t)
	st := newXferUpStore(t, w, nil)
	defer st.srv.Close()

	c := xferNewClient(t, w, st.srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	mtime := time.Date(2026, 5, 4, 12, 34, 56, 0, time.FixedZone("CEST", 2*3600))
	plaintext := []byte("v1.5 AEAD content payload for round-trip verification")

	upNode, err := c.Upload(context.Background(), root, "aead.txt", bytes.NewReader(plaintext), WithModificationTime(mtime))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if upNode.link == nil || upNode.kr == nil || upNode.link.FileProperties == nil {
		t.Fatal("Upload returned node missing link/key material")
	}
	if upNode.link.FileProperties.ContentKeyPacket == "" || upNode.RevisionID == "" {
		t.Fatalf("Upload returned incomplete link: %+v", upNode.link)
	}

	// Check commit body v2 fields and XAttr signed+encrypted metadata.
	st.mu.Lock()
	commit := st.commits[upNode.RevisionID]
	createBody := st.createBodies[0]
	st.mu.Unlock()
	if commit == nil {
		t.Fatal("commit request not captured on v2 route")
	}
	if _, present := commit["BlockList"]; present {
		t.Fatalf("commit body must not include BlockList: %v", commit["BlockList"])
	}
	if commit["ChecksumVerified"] != true || commit["SignatureAddress"] != w.addrEmail {
		t.Fatalf("commit fields = %v", commit)
	}
	if v, ok := commit["Photo"]; !ok || v != nil {
		t.Fatalf("commit Photo must be explicit null: %v", commit)
	}
	if v, present := createBody["IntendedUploadSize"]; !present || v != nil {
		t.Fatalf("small upload IntendedUploadSize must be explicit null, got %v present=%v", v, present)
	}

	// Node key from create body unwraps PKESK v6 ContentKeyPacket with AEAD=true.
	nodeKR, err := crypto.UnlockNodeKey(createBody["NodeKey"].(string), upNode.passphrase)
	if err != nil {
		t.Fatal(err)
	}
	skFromCKP, err := nodeKR.SessionKeyFromPacket(createBody["ContentKeyPacket"].(string))
	if err != nil || !skFromCKP.AEAD || skFromCKP.Algo != packet.CipherAES256 {
		t.Fatalf("ContentKeyPacket not AEAD AES256 PKESK v6: %+v err=%v", skFromCKP, err)
	}

	// XAttr decrypts with node key and verifies inline signature with address key.
	xattrPlain, hasSig, err := nodeKR.DecryptArmoredInlineVerifyWith(commit["XAttr"].(string), w.addrKR)
	if err != nil || !hasSig {
		t.Fatalf("XAttr signed decrypt: hasSig=%v err=%v", hasSig, err)
	}
	var xa struct {
		Common struct {
			ModificationTime string
			Size             int64
			BlockSizes       []int64
		}
	}
	if err := json.Unmarshal(xattrPlain, &xa); err != nil {
		t.Fatal(err)
	}
	wantTime := mtime.UTC().Format(time.RFC3339)
	if xa.Common.ModificationTime != wantTime || !strings.HasSuffix(xa.Common.ModificationTime, "Z") {
		t.Fatalf("ModificationTime = %q, want RFC3339 %q", xa.Common.ModificationTime, wantTime)
	}
	if xa.Common.Size != int64(len(plaintext)) || len(xa.Common.BlockSizes) != 1 || xa.Common.BlockSizes[0] != int64(len(plaintext)) {
		t.Fatalf("XAttr Common sizes = %+v", xa.Common)
	}

	// Upload block parses as SEIPDv2 AES-256-GCM with 128 KiB chunk size; EncSignature
	// is PKESK v3 + SEIPDv1 and decrypts cleanly with node key.
	st.mu.Lock()
	toks := st.revToTokens[upNode.RevisionID]
	tok1 := toks[1]
	enc1 := append([]byte(nil), st.cipherByToken[tok1]...)
	st.mu.Unlock()
	se := assertSEBlock(t, enc1, 2)
	if se.Cipher != packet.CipherAES256 || se.Mode != packet.AEADModeGCM || se.ChunkSizeByte != 11 {
		t.Fatalf("SEIPDv2 params = cipher %v mode %v chunkByte %d", se.Cipher, se.Mode, se.ChunkSizeByte)
	}
	if upNode.Size != int64(len(enc1)) {
		t.Fatalf("Upload Node.Size = %d, want encrypted block size %d", upNode.Size, len(enc1))
	}

	// Download directly from Upload-returned Node must work immediately.
	rc, err := c.Download(context.Background(), upNode)
	if err != nil {
		t.Fatalf("Download Upload node: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("Download Upload node = %d bytes (err=%v), want %d", len(got), err, len(plaintext))
	}

	// UploadRevision immediately on Upload-returned node reuses file content key.
	plainV2 := bytes.Repeat([]byte("new-revision-data-"), 500)
	ckpBefore := upNode.link.FileProperties.ContentKeyPacket
	upNode2, err := c.UploadRevision(context.Background(), upNode, bytes.NewReader(plainV2))
	if err != nil {
		t.Fatalf("UploadRevision on Upload node: %v", err)
	}
	if upNode2.link.FileProperties.ContentKeyPacket != ckpBefore {
		t.Fatal("UploadRevision changed file ContentKeyPacket")
	}
	rc2, err := c.Download(context.Background(), upNode2)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := io.ReadAll(rc2)
	_ = rc2.Close()
	if err != nil || !bytes.Equal(got2, plainV2) {
		t.Fatalf("Download after UploadRevision = %d bytes, err=%v", len(got2), err)
	}

}

func TestUploadRevisionModelAwareAEADAndLegacy(t *testing.T) {
	w := newWorld(t)
	st := newXferUpStore(t, w, nil)
	defer st.srv.Close()
	c := xferNewClient(t, w, st.srv)

	for _, tc := range []struct {
		name      string
		aead      bool
		wantSEVer int
	}{
		{"external v1.5 AEAD file via SessionKeyFromPacket produces SEIPDv2", true, 2},
		{"legacy v1 file produces SEIPDv1", false, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodePass := crypto.RandomPassphrase(32)
			var fileKR *crypto.Keyring
			var lockedArmor string
			var err error
			if tc.aead {
				_, lockedArmor, err = crypto.GenerateNodeKeyAEAD("fnode", nodePass)
			} else {
				_, lockedArmor, err = crypto.GenerateNodeKey("fnode", nodePass)
			}
			if err != nil {
				t.Fatal(err)
			}
			fileKR, err = crypto.UnlockNodeKey(lockedArmor, nodePass)
			if err != nil {
				t.Fatal(err)
			}
			var sk *crypto.SessionKey
			if tc.aead {
				sk, err = crypto.GenerateSessionKeyAEAD()
			} else {
				sk, err = crypto.GenerateSessionKey()
			}
			if err != nil {
				t.Fatal(err)
			}
			ckpB64, err := sk.ArmorKeyPacketBase64(fileKR)
			if err != nil {
				t.Fatal(err)
			}
			// Prove UploadRevision's exact unwrap path (SessionKeyFromPacket) sees profile.
			decSk, err := fileKR.SessionKeyFromPacket(ckpB64)
			if err != nil || decSk.AEAD != tc.aead || decSk.Algo != packet.CipherAES256 {
				t.Fatalf("SessionKeyFromPacket profile = %+v, err=%v", decSk, err)
			}
			ckpSig, err := fileKR.SignDetached(sk.Key)
			if err != nil {
				t.Fatal(err)
			}
			f := &Node{
				ShareID: w.shareID, VolumeID: "vol1", LinkID: "extf1", Name: "doc.bin", Type: NodeTypeFile,
				RevisionID: "rev-active", MIMEType: "application/octet-stream", kr: fileKR,
				passphrase: nodePass,
				link: &api.Link{
					LinkID: "extf1", Type: NodeTypeFile, NodeKey: lockedArmor, NodePassphrase: "x",
					FileProperties: &api.FileProperties{
						ContentKeyPacket: ckpB64, ContentKeyPacketSignature: ckpSig,
						ActiveRevision: api.RevisionMetadata{ID: "rev-active", State: 1},
					},
				},
			}

			newPlain := []byte("externally profiled new revision body")
			revNode, err := c.UploadRevision(context.Background(), f, bytes.NewReader(newPlain))
			if err != nil {
				t.Fatalf("UploadRevision: %v", err)
			}

			// Inspect block encryption and EncSignature packet versions via st maps.
			st.mu.Lock()
			revID := revNode.RevisionID
			toks := st.revToTokens[revID]
			encBlock := append([]byte(nil), st.cipherByToken[toks[1]]...)
			st.mu.Unlock()
			se := assertSEBlock(t, encBlock, tc.wantSEVer)
			if tc.aead && (se.Mode != packet.AEADModeGCM || se.ChunkSizeByte != 11) {
				t.Fatalf("AEAD SE params mode=%v chunk=%d", se.Mode, se.ChunkSizeByte)
			}

			plainBack, err := sk.DecryptBlock(encBlock)
			if err != nil || !bytes.Equal(plainBack, newPlain) {
				t.Fatalf("session key decrypt of new block failed: %v", err)
			}

			rc, err := c.Download(context.Background(), revNode)
			if err != nil {
				t.Fatalf("Download revised external file: %v", err)
			}
			got, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil || !bytes.Equal(got, newPlain) {
				t.Fatalf("Download revised external file mismatch: %d bytes err=%v", len(got), err)
			}
		})
	}
}

func TestUploadEncSignatureUsesPKESKv3AndSEIPDv1(t *testing.T) {
	w := newWorld(t)
	// Capture EncSignature directly from /drive/blocks JSON for an AEAD sk.
	sk, err := crypto.GenerateSessionKeyAEAD()
	if err != nil {
		t.Fatal(err)
	}
	pass := []byte("np")
	_, locked, err := crypto.GenerateNodeKeyAEAD("n", pass)
	if err != nil {
		t.Fatal(err)
	}
	nodeKR, err := crypto.UnlockNodeKey(locked, pass)
	if err != nil {
		t.Fatal(err)
	}
	blocks, _, _, _, err := encryptBlocks(context.Background(), sk, w.addrKR, nodeKR, []byte("12345678901234567890123456789012"), bytes.NewReader([]byte("hello")), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	pkV, seV := xferPacketVersions(t, blocks[0].encSig)
	if len(pkV) != 1 || pkV[0] != 3 || len(seV) != 1 || seV[0] != 1 {
		t.Fatalf("EncSignature packets = PKESK %v, SEIPD %v; want [3], [1]", pkV, seV)
	}
	rawSig, err := nodeKR.DecryptArmored(blocks[0].encSig)
	if err != nil {
		t.Fatalf("node key decrypt EncSignature: %v", err)
	}
	if err := w.addrKR.VerifyDetachedRaw([]byte("hello"), rawSig); err != nil {
		t.Fatalf("verify decrypted raw block sig: %v", err)
	}
}

func TestEncryptBlockSelfVerificationRetryAndFailure(t *testing.T) {
	orig := selfVerifyBlockDecrypt
	defer func() { selfVerifyBlockDecrypt = orig }()

	sk, err := crypto.GenerateSessionKeyAEAD()
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	selfVerifyBlockDecrypt = func(s *crypto.SessionKey, enc []byte) ([]byte, error) {
		calls++
		if calls == 1 {
			return []byte("corrupted plaintext"), nil
		}
		return s.DecryptBlock(enc)
	}
	chunk := []byte("self verify payload")
	enc, err := encryptBlockSelfVerified(sk, chunk)
	if err != nil {
		t.Fatalf("expected retry to recover from one mismatch: %v", err)
	}
	if calls != 2 {
		t.Fatalf("decrypt verify calls = %d, want 2 (1 initial + 1 retry)", calls)
	}
	back, err := sk.DecryptBlock(enc)
	if err != nil || !bytes.Equal(back, chunk) {
		t.Fatalf("final block content mismatch: %q err=%v", back, err)
	}

	selfVerifyBlockDecrypt = func(s *crypto.SessionKey, enc []byte) ([]byte, error) {
		calls++
		return []byte("always wrong"), nil
	}
	calls = 0
	if _, err := encryptBlockSelfVerified(sk, chunk); err == nil {
		t.Fatal("persistent self-verification mismatch must fail")
	}
	if calls != 2 {
		t.Fatalf("persistent mismatch calls = %d, want 2 (bounded 1 retry)", calls)
	}
}

func TestZeroByteUploadXAttrBlockSizesEmptySlice(t *testing.T) {
	w := newWorld(t)
	st := newXferUpStore(t, w, nil)
	defer st.srv.Close()
	c := xferNewClient(t, w, st.srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n, err := c.Upload(context.Background(), root, "zero.bin", bytes.NewReader(nil))
	if err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	xattrArmor := st.commits[n.RevisionID]["XAttr"].(string)
	st.mu.Unlock()
	raw, err := n.kr.DecryptArmored(xattrArmor)
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Common struct {
			BlockSizes []int64
		}
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Common.BlockSizes == nil || len(parsed.Common.BlockSizes) != 0 {
		t.Fatalf("zero-byte BlockSizes = %#v, want non-nil empty slice []", parsed.Common.BlockSizes)
	}
	// Also verify JSON literal encodes [] (not null and not [0]).
	if !bytes.Contains(raw, []byte(`"BlockSizes":[]`)) {
		t.Fatalf("zero-byte XAttr JSON must contain BlockSizes:[], got %s", raw)
	}
	rc, err := c.Download(context.Background(), n)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || len(got) != 0 {
		t.Fatalf("zero-byte Download = %q, err=%v", got, err)
	}
}

func TestUploadRevisionDraftConflictRecoveryAndSafety(t *testing.T) {
	w := newWorld(t)
	filePass := crypto.RandomPassphrase(32)
	_, fileArmor, err := crypto.GenerateNodeKey("f", filePass)
	if err != nil {
		t.Fatal(err)
	}
	fileKR, err := crypto.UnlockNodeKey(fileArmor, filePass)
	if err != nil {
		t.Fatal(err)
	}
	sk, _ := crypto.GenerateSessionKeyAEAD()
	ckp, err := sk.ArmorKeyPacketBase64(fileKR)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name         string
		clientUID    string
		draftRevID   string
		deleteFails  bool
		wantErr      bool
		wantConflict bool
		wantPosts    int
		wantDeletes  int
	}{
		{"own conflicting draft deleted and create retried once", "OWN", "conflict-draft-1", false, false, false, 2, 1},
		{"foreign client draft never deleted", "someone-else", "foreign-draft-9", false, true, true, 1, 0},
		{"empty draft ClientUID never deleted", "", "legacy-draft-2", false, true, true, 1, 0},
		{"own draft delete failure returns ErrDraftConflict without loop", "OWN", "conflict-draft-1", true, true, true, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newXferUpStore(t, w, nil)
			defer st.srv.Close()
			c := xferNewClient(t, w, st.srv)
			uid := c.clientUID
			if tc.clientUID != "OWN" {
				uid = tc.clientUID
			}
			if tc.deleteFails {
				st.deleteRevHook = func(path string, rw http.ResponseWriter) bool {
					rw.WriteHeader(http.StatusForbidden)
					xferWriteJSON(rw, map[string]any{"Code": 2011, "Error": "denied"})
					return true
				}
			}
			st.createRevHook = func(call int, m map[string]any, rw http.ResponseWriter) bool {
				if call == 1 {
					rw.WriteHeader(http.StatusConflict)
					xferWriteJSON(rw, map[string]any{
						"Code": 2500, "Error": "draft exists",
						"Details": map[string]any{
							"ConflictDraftRevisionID": tc.draftRevID,
							"ConflictDraftClientUID":  uid,
							"ConflictLinkID":          "ext-file",
						},
					})
					return true
				}
				return false
			}

			f := &Node{
				ShareID: w.shareID, VolumeID: "vol1", LinkID: "file1", Name: "f.txt", Type: NodeTypeFile,
				RevisionID: "active-rev", kr: fileKR, link: &api.Link{
					LinkID:         "file1",
					FileProperties: &api.FileProperties{ContentKeyPacket: ckp, ActiveRevision: api.RevisionMetadata{ID: "active-rev"}},
				},
			}
			_, err = c.UploadRevision(context.Background(), f, bytes.NewReader([]byte("new rev body")))
			st.mu.Lock()
			gotPosts := len(st.revCreateBody)
			gotDeletes := len(st.deletedRevURLs)
			deletedURL := ""
			if gotDeletes > 0 {
				deletedURL = st.deletedRevURLs[0]
			}
			st.mu.Unlock()
			if (err != nil) != tc.wantErr {
				t.Fatalf("UploadRevision err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantConflict && !errors.Is(err, ErrDraftConflict) {
				t.Fatalf("err = %v, want ErrDraftConflict", err)
			}
			if tc.wantConflict && tc.draftRevID != "" && !strings.Contains(err.Error(), tc.draftRevID) {
				t.Fatalf("error message %q must mention conflicting draft %s", err, tc.draftRevID)
			}
			if gotPosts != tc.wantPosts || gotDeletes != tc.wantDeletes {
				t.Fatalf("posts=%d (want %d), deletes=%d (want %d), err=%v", gotPosts, tc.wantPosts, gotDeletes, tc.wantDeletes, err)
			}
			if gotDeletes == 1 && deletedURL != fmt.Sprintf("/drive/v2/volumes/vol1/files/file1/revisions/%s", tc.draftRevID) {
				t.Fatalf("deleted URL = %s", deletedURL)
			}
		})
	}
}

func TestUploadStorage404TokenRefresh(t *testing.T) {
	w := newWorld(t)
	var blockURLCalls atomic.Int32
	var postCalls atomic.Int32
	var secondBodyLen atomic.Int32

	var srvSelf *httptest.Server
	mux3 := http.NewServeMux()
	addAcctHandlers(t, w, mux3)
	mux3.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
		n := blockURLCalls.Add(1)
		tok := "tok-stale"
		if n > 1 {
			tok = "tok-fresh"
		}
		xferWriteJSON(rw, map[string]any{"Code": 1000, "UploadLinks": []map[string]any{
			{"Index": 1, "Token": tok, "BareURL": srvSelf.URL + "/up"},
		}})
	})
	mux3.HandleFunc("/up", func(rw http.ResponseWriter, r *http.Request) {
		postCalls.Add(1)
		if r.Header.Get("pm-storage-token") == "tok-stale" {
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("pm-storage-token") != "tok-fresh" {
			rw.WriteHeader(http.StatusForbidden)
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		fh, _, err := r.FormFile("Block")
		if err != nil {
			rw.WriteHeader(http.StatusBadRequest)
			return
		}
		data, _ := io.ReadAll(fh)
		_ = fh.Close()
		secondBodyLen.Store(int32(len(data)))
		rw.WriteHeader(http.StatusOK)
	})
	srvSelf = httptest.NewServer(mux3)
	defer srvSelf.Close()

	c := xferNewClient(t, w, srvSelf)
	b := &block{index: 1, enc: []byte("encrypted-block-payload"), token: "tok-stale"}
	links, err := c.requestBlockURLs(context.Background(), "vol1", "", "l1", "r1", []*block{b})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.uploadBlock(context.Background(), "vol1", "l1", "r1", b, links[0], nil); err != nil {
		t.Fatalf("uploadBlock with 404 token refresh: %v", err)
	}
	if blockURLCalls.Load() != 2 || postCalls.Load() != 2 || secondBodyLen.Load() != int32(len("encrypted-block-payload")) {
		t.Fatalf("blockURL calls=%d post calls=%d second body len=%d, want 2, 2, %d",
			blockURLCalls.Load(), postCalls.Load(), secondBodyLen.Load(), len("encrypted-block-payload"))
	}

	// Persistent storage 404 must stop after 1 + maxBlockUploadTokenRefreshes posts.
	p2Hits := new(atomic.Int32)
	p2URLCalls := new(atomic.Int32)
	p2Mux := http.NewServeMux()
	var p2Srv *httptest.Server
	p2Mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	p2Mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	p2Mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	p2Mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
		p2URLCalls.Add(1)
		xferWriteJSON(rw, map[string]any{"Code": 1000, "UploadLinks": []map[string]any{
			{"Index": 1, "Token": "bad", "BareURL": p2Srv.URL + "/p"},
		}})
	})
	p2Mux.HandleFunc("/p", func(rw http.ResponseWriter, r *http.Request) {
		p2Hits.Add(1)
		rw.WriteHeader(http.StatusNotFound)
	})
	p2Srv = httptest.NewServer(p2Mux)
	defer p2Srv.Close()
	c2 := xferNewClient(t, w, p2Srv)
	b2 := &block{index: 1, enc: []byte("abc"), token: "bad"}
	l2 := []uploadLink{{Index: 1, Token: "bad", BareURL: p2Srv.URL + "/p"}}
	err = c2.uploadBlock(context.Background(), "vol1", "l1", "r1", b2, l2[0], nil)
	if err == nil {
		t.Fatal("persistent 404 must error")
	}
	if got := p2Hits.Load(); got != 1+maxBlockUploadTokenRefreshes {
		t.Fatalf("persistent 404 storage POSTs = %d, want %d", got, 1+maxBlockUploadTokenRefreshes)
	}
	if got := p2URLCalls.Load(); got != maxBlockUploadTokenRefreshes {
		t.Fatalf("persistent 404 refresh URL calls = %d, want %d", got, maxBlockUploadTokenRefreshes)
	}
}

func TestBlockUploadRetryAfterAndRetryableStatuses(t *testing.T) {
	apiErr := &api.Error{Code: 429, HTTPStatus: http.StatusTooManyRequests, RetryAfter: 7 * time.Second}
	if got := blockUploadRetryDelay(apiErr, 0); got != 7*time.Second {
		t.Fatalf("429 Retry-After delay = %v, want 7s", got)
	}
	s503 := &api.Error{Code: 503, HTTPStatus: http.StatusServiceUnavailable, RetryAfter: 11 * time.Second}
	if got := blockUploadRetryDelay(s503, 2); got != 11*time.Second {
		t.Fatalf("503 Retry-After delay = %v, want 11s", got)
	}
	if d := blockUploadRetryDelay(&api.Error{HTTPStatus: 500}, 0); d < blockUploadBackoff {
		t.Fatalf("default backoff too small: %v", d)
	}
	for _, code := range []int{408, 429, 499, 500, 502, 503, 504} {
		if !isRetryableBlockHTTPStatus(code) {
			t.Fatalf("status %d must be retryable for block upload", code)
		}
	}
	for _, code := range []int{400, 403, 404, 422} {
		if isRetryableBlockHTTPStatus(code) {
			t.Fatalf("status %d must NOT be ordinary-retryable (404 handled by token refresh)", code)
		}
	}
}

func TestUploadBlocksSequentialFallbackAfterServerErrors(t *testing.T) {
	var mu sync.Mutex
	inFlight := 0
	sawConcurrent := false
	var urls []string
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		inFlight++
		cur := inFlight
		mu.Unlock()
		defer func() {
			mu.Lock()
			inFlight--
			mu.Unlock()
		}()
		if cur > 1 {
			mu.Lock()
			sawConcurrent = true
			mu.Unlock()
			time.Sleep(10 * time.Millisecond)
			return &http.Response{StatusCode: http.StatusServiceUnavailable, Header: http.Header{},
				Body: io.NopCloser(strings.NewReader(`{"Code":503,"Error":"busy"}`))}, nil
		}
		time.Sleep(5 * time.Millisecond)
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{},
			Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})
	c := &Client{api: api.New(api.Config{
		BaseURL: "http://127.0.0.1", AppVersion: "test", Backoff: time.Millisecond,
		HTTPClient: &http.Client{Transport: rt},
	})}
	blocks := make([]*block, 8)
	links := make([]uploadLink, 8)
	for i := range blocks {
		blocks[i] = &block{index: i + 1, enc: []byte{byte(i + 1)}, token: fmt.Sprintf("tok%d", i)}
		links[i] = uploadLink{Index: i + 1, Token: fmt.Sprintf("tok%d", i), BareURL: fmt.Sprintf("http://127.0.0.1/b/%d", i)}
		urls = append(urls, links[i].BareURL)
	}
	err := c.uploadBlocks(context.Background(), "v", "l", "r", blocks, links, 8, transferOptions{parallelism: 4})
	if err != nil {
		t.Fatalf("uploadBlocks sequential fallback should recover server-timeout concurrency overload: %v", err)
	}
	if !sawConcurrent {
		t.Fatal("fixture never observed concurrent requests (parallel phase did not run)")
	}
	_ = urls
}

func TestClientBlockSemaphoreBoundsConcurrentTransfers(t *testing.T) {
	w := newWorld(t)
	var active atomic.Int32
	var maxSeen atomic.Int32
	bumpMax := func(v int32) {
		for {
			m := maxSeen.Load()
			if v <= m || maxSeen.CompareAndSwap(m, v) {
				return
			}
		}
	}
	srv := xferNewServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/slow-block", func(rw http.ResponseWriter, r *http.Request) {
			cur := active.Add(1)
			bumpMax(cur)
			time.Sleep(20 * time.Millisecond)
			active.Add(-1)
			_, _ = rw.Write([]byte("x"))
		})
	})
	defer srv.Close()

	c, err := New(context.Background(), xferAPIClient(srv), w.pass, WithBlockConcurrency(2))
	if err != nil {
		t.Fatal(err)
	}
	// Verify c.blockSem configured to 2 and cap holds across concurrent uploadBlocks calls.
	if cap(c.blockSem) != 2 {
		t.Fatalf("blockSem capacity = %d, want 2", cap(c.blockSem))
	}
	doOne := func(n int) error {
		blocks := make([]*block, n)
		links := make([]uploadLink, n)
		for i := range blocks {
			blocks[i] = &block{index: i + 1, plain: []byte("x"), enc: []byte("cipher"), token: "t"}
			links[i] = uploadLink{Index: i + 1, Token: "t", BareURL: srv.URL + "/slow-block"}
		}
		// /slow-block handles POST too (ServeMux pattern matches any method).
		return c.uploadBlocks(context.Background(), "vol1", "l", "r", blocks, links, int64(n), transferOptions{parallelism: 4})
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	for k := 0; k < 2; k++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errCh <- doOne(6)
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
		t.Fatalf("max concurrent block transfers = %d, want <= 2", maxSeen.Load())
	}
}

func TestUploadConflictWithActiveRevisionNeverDeletesLinkNode(t *testing.T) {
	w := newWorld(t)
	nameHash := crypto.NameHash("notes.txt", w.rootHashKey)
	checks, deletes := 0, 0
	st := newXferUpStore(t, w, nil)
	defer st.srv.Close()
	st.createDraftHook = func(call int, m map[string]any, rw http.ResponseWriter) bool {
		rw.WriteHeader(http.StatusConflict)
		xferWriteJSON(rw, map[string]any{
			"Code": 2500, "Error": "exists",
			"Details": map[string]any{
				"ConflictLinkID": "active-file", "ConflictDraftRevisionID": "some-draft-rev",
				"ConflictDraftClientUID": "client-uid", "ConflictRevisionID": "active-rev-id",
			},
		})
		return true
	}
	c := xferNewClient(t, w, st.srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	apiErr := &api.Error{Code: 2500, Details: json.RawMessage(`{"ConflictLinkID":"active-file","ConflictDraftRevisionID":"some-draft-rev","ConflictDraftClientUID":"` + c.clientUID + `","ConflictRevisionID":"active-rev-id"}`)}
	if id, found := c.findOwnPendingDraft(context.Background(), "vol1", w.rootID, nameHash, c.clientUID, apiErr); found {
		t.Fatalf("findOwnPendingDraft returned %q for node with active revision", id)
	}
	if checks != 0 || deletes != 0 {
		t.Fatalf("unexpected check/delete side effects: %d, %d", checks, deletes)
	}
	if _, err := c.Upload(context.Background(), root, "notes.txt", bytes.NewReader([]byte("x"))); err == nil {
		t.Fatal("Upload with ConflictRevisionID must fail rather than deleting node")
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.deletedNodes) != 0 {
		t.Fatalf("delete_multiple called for node with active revision: %v", st.deletedNodes)
	}
}

func TestDriveBlocksRequestOmitsDeprecatedFieldsAndSendsEmptyThumbnails(t *testing.T) {
	raw, err := json.Marshal(api.BlockUploadReq{
		AddressID: "a", VolumeID: "v", LinkID: "l", RevisionID: "r",
		BlockList:     []api.BlockUploadInfo{{Index: 1, EncSignature: "s", Verifier: api.BlockUploadVerifier{Token: "d"}}},
		ThumbnailList: []any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, bad := range []string{`"ShareID"`, `"Size"`, `"Hash"`} {
		if strings.Contains(s, bad) {
			t.Fatalf("/drive/blocks body contains deprecated field %s: %s", bad, s)
		}
	}
	if !strings.Contains(s, `"ThumbnailList":[]`) {
		t.Fatalf("ThumbnailList must serialize as []: %s", s)
	}
}
