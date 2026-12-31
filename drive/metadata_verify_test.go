package drive

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

func metadataTestClient(w *world) *Client {
	return &Client{
		keys: &crypto.KeyringSet{
			Addresses: map[string]*crypto.Keyring{w.addrID: w.addrKR},
		},
		addrID:        w.addrID,
		addrEmail:     w.addrEmail,
		addressEmails: map[string]string{w.addrID: w.addrEmail},
	}
}

func testPassLink(t *testing.T, w *world, name string, signName bool, passSigMode string) *api.Link {
	t.Helper()
	nodePass := crypto.RandomPassphrase(32)
	_, nodeKeyArmor, err := crypto.GenerateNodeKey("n", nodePass)
	if err != nil {
		t.Fatal(err)
	}
	passMsg, err := w.rootKR.EncryptArmored(nodePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	var passSig string
	if passSigMode != "omit" {
		body := nodePass
		if passSigMode == "wrong" {
			body = []byte("different payload")
		}
		passSig, err = w.addrKR.SignDetached(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	var nameMsg string
	if signName {
		nameMsg, err = w.rootKR.EncryptArmoredSigned([]byte(name), nil, w.addrKR)
	} else {
		nameMsg, err = w.rootKR.EncryptArmored([]byte(name), nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	return &api.Link{
		LinkID:                  "child1",
		ParentLinkID:            w.rootID,
		Type:                    NodeTypeFile,
		Name:                    nameMsg,
		NodeKey:                 nodeKeyArmor,
		NodePassphrase:          passMsg,
		NodePassphraseSignature: passSig,
		SignatureEmail:          w.addrEmail,
		NameSignatureEmail:      w.addrEmail,
	}
}

func TestNodeMetadataSignaturesVerifiedOnLoad(t *testing.T) {
	w := newWorld(t)
	parent := &Node{LinkID: w.rootID, kr: w.rootKR, hashKey: w.rootHashKey}
	ctx := context.Background()

	c := metadataTestClient(w)
	good := testPassLink(t, w, "report.pdf", true, "good")
	n, err := c.nodeFromLink(ctx, parent, good)
	if err != nil || n == nil || n.Name != "report.pdf" {
		gotName := ""
		if n != nil {
			gotName = n.Name
		}
		t.Fatalf("valid metadata rejected: name=%q err=%v", gotName, err)
	}

	badPass := testPassLink(t, w, "report.pdf", true, "wrong")
	if _, err := c.nodeFromLink(ctx, parent, badPass); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("invalid detached pass signature accepted: %v", err)
	}

	unsignedName := testPassLink(t, w, "legacy.txt", false, "good")
	if _, err := c.nodeFromLink(ctx, parent, unsignedName); err != nil {
		t.Fatalf("default mode rejected unsigned legacy name: %v", err)
	}

	c.strictSignatures = true
	if _, err := c.nodeFromLink(ctx, parent, unsignedName); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("strict mode accepted unsigned name: %v", err)
	}
	noPassSig := testPassLink(t, w, "report.pdf", true, "omit")
	if _, err := c.nodeFromLink(ctx, parent, noPassSig); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("strict mode accepted missing pass sig: %v", err)
	}
	if _, err := c.nodeFromLink(ctx, parent, good); err != nil {
		t.Fatalf("strict mode rejected fully signed link: %v", err)
	}
}

func TestInlineNameSignatureBadSigRejectedWithoutExternalFetch(t *testing.T) {
	w := newWorld(t)
	parent := &Node{LinkID: w.rootID, kr: w.rootKR, hashKey: w.rootHashKey}
	c := metadataTestClient(w)
	link := testPassLink(t, w, "signed-name", true, "good")

	// Tamper inside ciphertext base64 body; keep field lengths valid.
	mid := len(link.Name) / 2
	repl := byte('A')
	if link.Name[mid] == 'A' {
		repl = 'B'
	}
	link.Name = link.Name[:mid] + string(repl) + link.Name[mid+1:]

	if _, err := c.nodeFromLink(context.Background(), parent, link); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("tampered inline name accepted: %v", err)
	}
}

func TestExternalSignerPublicKeyFetchCachedAcrossManifestAndBlocks(t *testing.T) {
	externalEmail := "external-signer@other.example"
	extPass := crypto.RandomPassphrase(32)
	_, extArmor, err := crypto.GenerateNodeKey("ext", extPass)
	if err != nil {
		t.Fatal(err)
	}
	extKR, err := crypto.UnlockNodeKey(extArmor, extPass)
	if err != nil {
		t.Fatal(err)
	}
	pubArmor, err := extKR.PublicArmored()
	if err != nil {
		t.Fatal(err)
	}

	filePass := []byte("fp")
	_, fileLocked, err := crypto.GenerateNodeKey("file2", filePass)
	if err != nil {
		t.Fatal(err)
	}
	fileKR, err := crypto.UnlockNodeKey(fileLocked, filePass)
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
	ckpSig, err := fileKR.SignDetached(sk.Key)
	if err != nil {
		t.Fatal(err)
	}

	plaintexts := [][]byte{[]byte("alpha-"), []byte("beta-"), []byte("gamma")}
	encs := make([][]byte, len(plaintexts))
	hashes := make([]string, len(plaintexts))
	encSigs := make([]string, len(plaintexts))
	manifestInput := make([]byte, 0, len(plaintexts)*sha256.Size)
	for i, pt := range plaintexts {
		enc, err := sk.EncryptBlock(pt)
		if err != nil {
			t.Fatal(err)
		}
		encs[i] = enc
		sum := sha256.Sum256(enc)
		hashes[i] = base64.StdEncoding.EncodeToString(sum[:])
		manifestInput = append(manifestInput, sum[:]...)

		sigArm, err := extKR.SignDetached(pt)
		if err != nil {
			t.Fatal(err)
		}
		es, err := fileKR.EncryptArmored([]byte(sigArm), nil)
		if err != nil {
			t.Fatal(err)
		}
		encSigs[i] = es
	}
	manifestSig, err := extKR.SignDetached(manifestInput)
	if err != nil {
		t.Fatal(err)
	}

	var keyCalls atomic.Int32
	var badManifestKeyCalls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/keys", func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("Email") {
		case externalEmail:
			keyCalls.Add(1)
		case "bad-signer@other.example":
			badManifestKeyCalls.Add(1)
		default:
			t.Errorf("unexpected Email query: %s", r.URL.Query().Get("Email"))
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"Code": 1000, "Keys": []map[string]any{{"PublicKey": pubArmor, "Flags": 3}},
		})
	})
	blocks := make([]map[string]any, len(plaintexts))
	for i := range plaintexts {
		blocks[i] = map[string]any{
			"Index": i + 1, "BareURL": "", "Token": "tok", "Hash": hashes[i], "EncSignature": encSigs[i],
		}
	}
	var srv *httptest.Server
	mux.HandleFunc("/drive/v2/volumes/v1/files/f1/revisions/rev1", func(rw http.ResponseWriter, r *http.Request) {
		allBlocks := make([]map[string]any, len(blocks))
		for i, b := range blocks {
			cp := map[string]any{}
			for k, v := range b {
				cp[k] = v
			}
			cp["BareURL"] = fmt.Sprintf("%s/b/%d", srv.URL, i+1)
			allBlocks[i] = cp
		}
		outBlocks := coreBlocksPage(r, allBlocks, revisionBlockPageSize)
		ms := manifestSig
		if r.URL.Query().Get("bad") == "1" {
			ms = "-----BEGIN PGP SIGNATURE-----\ninvalid\n-----END PGP SIGNATURE-----"
		}
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"Code": 1000,
			"Revision": map[string]any{
				"ID": "rev1", "ManifestSignature": ms, "SignatureEmail": externalEmail, "Blocks": outBlocks,
			},
		})
	})
	mux.HandleFunc("/b/", func(rw http.ResponseWriter, r *http.Request) {
		n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/b/"))
		if n >= 1 && n <= len(encs) {
			_, _ = rw.Write(encs[n-1])
			return
		}
		http.NotFound(rw, r)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	c := &Client{
		api:           api.New(api.Config{BaseURL: srv.URL, AppVersion: "external-drive-test@1.0.0-alpha"}),
		keys:          &crypto.KeyringSet{Addresses: map[string]*crypto.Keyring{}},
		addressEmails: map[string]string{},
	}
	f := &Node{
		ShareID: "s1", VolumeID: "v1", LinkID: "f1", Name: "f.bin", Type: NodeTypeFile, kr: fileKR,
		link: &api.Link{LinkID: "f1", FileProperties: &api.FileProperties{
			ContentKeyPacket: ckp, ContentKeyPacketSignature: ckpSig,
			ActiveRevision: api.RevisionMetadata{ID: "rev1", Size: 1024},
		}},
	}

	rc, err := c.Download(context.Background(), f)
	if err != nil {
		t.Fatalf("Download on external-signed file: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil {
		t.Fatal(err)
	}
	want := strings.Join([]string{"alpha-", "beta-", "gamma"}, "")
	if string(got) != want {
		t.Fatalf("downloaded = %q, want %q", got, want)
	}
	if n := keyCalls.Load(); n != 1 {
		t.Fatalf("/core/v4/keys calls for one external email = %d, want 1 (cached across manifest and blocks)", n)
	}
}

func TestExternalSignerMissingKeysNegativeCached(t *testing.T) {
	email := "missing-keys@other.example"
	var calls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/keys", func(rw http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("Email"); got != email {
			t.Errorf("Email = %q", got)
		}
		calls.Add(1)
		_, _ = rw.Write([]byte(`{"Code":1000,"Keys":[]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &Client{api: api.New(api.Config{BaseURL: srv.URL, AppVersion: "external-drive-test@1.0.0-alpha"})}

	for i := 0; i < 3; i++ {
		if _, ok := c.externalPublicKeyring(context.Background(), email); ok {
			t.Fatal("unexpected public key found for empty directory response")
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("negative cache missed: %d HTTP calls, want 1", calls.Load())
	}
}

func TestTrashListBatchesAndPaginatesUntilEmptyPage(t *testing.T) {
	w := newWorld(t)
	const total = 180
	linkMaps := map[string]map[string]any{}
	idsPage0 := make([]string, 0, 120)
	idsPage1 := make([]string, 0, 60)
	for i := 0; i < total; i++ {
		id := fmt.Sprintf("trash-%03d", i)
		name := fmt.Sprintf("file-%03d.txt", i)
		nameMsg, err := w.rootKR.EncryptArmored([]byte(name), nil)
		if err != nil {
			t.Fatal(err)
		}
		lm := map[string]any{
			"LinkID": id, "ParentLinkID": w.rootID, "Type": NodeTypeFile, "State": 2, "Size": 10,
			"Name": nameMsg, "MIMEType": "text/plain",
		}
		linkMaps[id] = lm
		if i < 120 {
			idsPage0 = append(idsPage0, id) // short first page (<150) is not last
		} else {
			idsPage1 = append(idsPage1, id)
		}
	}

	var batchCalls, singleGets, page2Calls atomic.Int32
	muxExtra := func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/trash", func(rw http.ResponseWriter, r *http.Request) {
			page, _ := strconv.Atoi(r.URL.Query().Get("Page"))
			switch page {
			case 0:
				_, _ = rw.Write(mustJSON(t, map[string]any{"Code": 1000, "TrashedLinkIDs": idsPage0}))
			case 1:
				_, _ = rw.Write(mustJSON(t, map[string]any{"Code": 1000, "TrashedLinkIDs": idsPage1}))
			default:
				page2Calls.Add(1)
				_, _ = rw.Write(mustJSON(t, map[string]any{"Code": 1000, "TrashedLinkIDs": []string{}}))
			}
		})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			batchCalls.Add(1)
			var req struct{ LinkIDs []string }
			_ = json.NewDecoder(r.Body).Decode(&req)
			if len(req.LinkIDs) > 100 {
				t.Errorf("batch size %d exceeds 100", len(req.LinkIDs))
			}
			links := make([]map[string]any, 0, len(req.LinkIDs))
			for _, id := range req.LinkIDs {
				links = append(links, map[string]any{"Link": linkMaps[id]})
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Links": links})
		})
		mux.HandleFunc("/drive/shares/"+w.shareID+"/links/", func(rw http.ResponseWriter, r *http.Request) {
			singleGets.Add(1)
			id := strings.TrimPrefix(r.URL.Path, "/drive/shares/"+w.shareID+"/links/")
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Link": linkMaps[id]})
		})
	}
	srv := w.newServer(t, muxExtra)
	defer srv.Close()
	c := w.newClient(t, srv)
	root := &Node{ShareID: w.shareID, VolumeID: "vol1", LinkID: w.rootID, Type: NodeTypeFolder, kr: w.rootKR}

	entries, err := c.TrashList(context.Background(), root)
	if err != nil {
		t.Fatalf("TrashList: %v", err)
	}
	if len(entries) != total {
		t.Fatalf("entries = %d, want %d", len(entries), total)
	}
	for _, e := range entries {
		if !e.NameKnown || e.Name == "" {
			t.Fatalf("unresolved entry: %+v", e)
		}
	}
	if batchCalls.Load() != 2 {
		t.Fatalf("batch calls = %d, want 2 (100 + 80)", batchCalls.Load())
	}
	if singleGets.Load() != 0 {
		t.Fatalf("single link GETs = %d, want 0 when batch succeeds", singleGets.Load())
	}
	if page2Calls.Load() != 1 {
		t.Fatalf("expected page 2 empty check to run once, got %d", page2Calls.Load())
	}
}

func TestTrashListFallsBackToSingleLinkBatchWhenBatchFails(t *testing.T) {
	w := newWorld(t)
	byID := map[string]map[string]any{}
	for _, id := range []string{"tr1", "tr2"} {
		byID[id] = map[string]any{
			"LinkID": id, "ParentLinkID": w.rootID, "Type": NodeTypeFile, "State": 2, "Size": 5,
			"Name": mustArmor(t, w), "MIMEType": "text/plain",
		}
	}
	var multiCalls, singleCalls, legacyGets atomic.Int32
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/trash", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write(mustJSON(t, map[string]any{"Code": 1000, "TrashedLinkIDs": []string{"tr1", "tr2"}}))
		})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			var req struct {
				LinkIDs []string `json:"LinkIDs"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			if len(req.LinkIDs) > 1 {
				multiCalls.Add(1)
				rw.WriteHeader(http.StatusBadRequest)
				_, _ = rw.Write([]byte(`{"Code":2001,"Error":"multi-link batch disabled in test"}`))
				return
			}
			singleCalls.Add(1)
			items := make([]any, 0, len(req.LinkIDs))
			for _, id := range req.LinkIDs {
				if lm, ok := byID[id]; ok {
					items = append(items, coreLinkEnvelope(lm))
				}
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Links": items})
		})
		mux.HandleFunc("/drive/shares/", func(rw http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/links/") {
				legacyGets.Add(1)
			}
			rw.WriteHeader(http.StatusNotFound)
		})
	})
	defer srv.Close()
	c := w.newClient(t, srv)
	root := &Node{ShareID: w.shareID, VolumeID: "vol1", LinkID: w.rootID, Type: NodeTypeFolder, kr: w.rootKR}
	entries, err := c.TrashList(context.Background(), root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("fallback TrashList entries=%+v err=%v", entries, err)
	}
	for _, e := range entries {
		if !e.NameKnown {
			t.Fatalf("entry name unresolved after batch-of-1 fallback: %+v", e)
		}
	}
	if multiCalls.Load() != 1 || singleCalls.Load() != 2 || legacyGets.Load() != 0 {
		t.Fatalf("multi=%d single=%d legacyGET=%d, want 1/2/0", multiCalls.Load(), singleCalls.Load(), legacyGets.Load())
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustArmor(t *testing.T, w *world) string {
	t.Helper()
	s, err := w.rootKR.EncryptArmored([]byte("fallback.txt"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
