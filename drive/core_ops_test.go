package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

func TestCoreCreateFolderMapsNameConflict2500(t *testing.T) {
	w := newWorld(t)
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders", func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = rw.Write([]byte(`{"Code":2500,"Error":"Link with same name exists","Details":{}}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.CreateFolder(context.Background(), root, "duplicate")
	if !errors.Is(err, ErrNameConflict) {
		t.Fatalf("CreateFolder err = %v, want ErrNameConflict", err)
	}
	var apiErr *api.Error
	if !errors.As(err, &apiErr) || apiErr.Code != 2500 {
		t.Fatalf("underlying *api.Error code 2500 not preserved: %v", err)
	}
}

func TestCoreRevisionsFiltersDraftAndDeleted(t *testing.T) {
	w := newWorld(t)
	called := false
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/files/f1/revisions", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				t.Errorf("revisions method = %s", r.Method)
			}
			called = true
			_, _ = rw.Write([]byte(`{"Code":1000,"Revisions":[
				{"ID":"rA","Size":300,"CreateTime":30,"State":1,"ManifestSignature":"mA","SignatureEmail":"a@x","XAttr":"xa","ChecksumVerified":true},
				{"ID":"rD0","Size":100,"CreateTime":25,"State":0},
				{"ID":"rO","Size":200,"CreateTime":20,"State":2,"SignatureEmail":"b@x"},
				{"ID":"rDel","Size":50,"CreateTime":10,"State":3},
				{"ID":"rD1","Size":10,"CreateTime":5,"State":0}
			]}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	f := &Node{
		ShareID: w.shareID, VolumeID: "vol1", LinkID: "f1", Type: NodeTypeFile, RevisionID: "rA",
		link: &api.Link{FileProperties: &api.FileProperties{ActiveRevision: api.RevisionMetadata{ID: "rA"}}},
	}
	revs, err := c.Revisions(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	if !called || len(revs) != 2 {
		t.Fatalf("revisions called=%v len=%d, want 2 (active + obsolete only)", called, len(revs))
	}
	if revs[0].ID != "rA" || revs[0].State != RevisionActive || !revs[0].Current || revs[0].ManifestSignature != "mA" || revs[0].SignatureEmail != "a@x" || revs[0].XAttr != "xa" || !revs[0].ChecksumVerified || revs[0].Size != 300 {
		t.Fatalf("active revision = %+v", revs[0])
	}
	if revs[1].ID != "rO" || revs[1].State != RevisionObsolete || revs[1].Current {
		t.Fatalf("obsolete revision = %+v", revs[1])
	}
	// Source compatibility constants remain defined.
	if RevisionDraft != 0 || RevisionActive != 1 || RevisionObsolete != 2 || RevisionDeleted != 3 {
		t.Fatal("revision state constants changed values")
	}
}

// coreEncryptedRevision builds one encrypted block, its manifest signature and
// the file-level key material shared across revisions of a file.
func coreEncryptedRevision(t *testing.T, w *world, sk *crypto.SessionKey, nodeKR *crypto.Keyring, plaintext []byte) (enc []byte, hashB64, manifestSig, encSig string) {
	t.Helper()
	enc, err := sk.EncryptBlock(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(enc)
	hashB64 = base64.StdEncoding.EncodeToString(sum[:])
	manifestSig = manifestSigForHashes(t, w, hashB64)
	plainSig, err := w.addrKR.SignDetached(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	encSig, err = nodeKR.EncryptArmored([]byte(plainSig), nil)
	if err != nil {
		t.Fatal(err)
	}
	return enc, hashB64, manifestSig, encSig
}

func TestCoreRestoreRevisionRefreshesNodeForDownload(t *testing.T) {
	w := newWorld(t)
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
	nameMsg, err := w.rootKR.EncryptArmoredSigned([]byte("doc.txt"), nil, w.addrKR)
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

	contentA := []byte("revision A content")
	contentB := []byte("revision B restored content")
	encA, hashA, manA, sigA := coreEncryptedRevision(t, w, sk, nodeKR, contentA)
	encB, hashB, manB, sigB := coreEncryptedRevision(t, w, sk, nodeKR, contentB)

	linkPayload := func(activeRevID string, size int64, createTime int64) map[string]any {
		return map[string]any{
			"LinkID": "f1", "ParentLinkID": w.rootID, "Type": NodeTypeFile, "State": 1,
			"Name": nameMsg, "Size": size, "MIMEType": "text/plain",
			"NodeKey": nodeArmor, "NodePassphrase": passMsg, "NodePassphraseSignature": passSig,
			"SignatureEmail": w.addrEmail, "NameSignatureEmail": w.addrEmail,
			"FileProperties": map[string]any{
				"ContentKeyPacket": ckp, "ContentKeyPacketSignature": ckpSig,
				"ActiveRevision": map[string]any{"ID": activeRevID, "Size": size, "CreateTime": createTime, "State": 1},
			},
		}
	}

	var mu sync.Mutex
	restored := false
	revRequests := []string{}

	var srv *httptest.Server
	srv = coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write(coreChildrenJSON(t, []string{"f1"}, nil, false))
		})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			mu.Lock()
			isRestored := restored
			mu.Unlock()
			lm := linkPayload("revA", int64(len(encA)), 1700000100)
			if isRestored {
				lm = linkPayload("revB", int64(len(encB)), 1700000200)
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Links": []any{coreLinkEnvelope(lm)}})
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/files/f1/revisions/revB/restore", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("restore method = %s, want POST", r.Method)
			}
			mu.Lock()
			restored = true
			mu.Unlock()
			rw.WriteHeader(http.StatusAccepted)
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
		revHandler := func(rw http.ResponseWriter, r *http.Request) {
			revID := ""
			switch {
			case strings.HasSuffix(r.URL.Path, "/revA"):
				revID = "revA"
			case strings.HasSuffix(r.URL.Path, "/revB"):
				revID = "revB"
			default:
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			mu.Lock()
			revRequests = append(revRequests, revID)
			mu.Unlock()
			manifestSig, hash, encSig := manA, hashA, sigA
			if revID == "revB" {
				manifestSig, hash, encSig = manB, hashB, sigB
			}
			allBlocks := []map[string]any{{
				"Index": 1, "BareURL": srv.URL + "/blocks/" + revID, "Token": "tok", "Hash": hash, "EncSignature": encSig,
			}}
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Revision": map[string]any{
				"ID": revID, "State": 1, "ManifestSignature": manifestSig, "SignatureEmail": w.addrEmail,
				"Blocks": coreBlocksPage(r, allBlocks, revisionBlockPageSize),
			}})
		}
		mux.HandleFunc("/drive/v2/volumes/vol1/files/f1/revisions/", revHandler)
		mux.HandleFunc("/blocks/revA", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(encA) })
		mux.HandleFunc("/blocks/revB", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(encB) })
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	kids, err := c.List(context.Background(), root)
	if err != nil || len(kids) != 1 {
		t.Fatalf("List = %d, %v", len(kids), err)
	}
	f := kids[0]
	if f.RevisionID != "revA" {
		t.Fatalf("initial RevisionID = %s, want revA", f.RevisionID)
	}
	rc, err := c.Download(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	gotA, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(gotA, contentA) {
		t.Fatalf("pre-restore download = %q, %v", gotA, err)
	}

	mu.Lock()
	revRequests = nil
	mu.Unlock()

	if err := c.RestoreRevision(context.Background(), f, "revB"); err != nil {
		t.Fatalf("RestoreRevision: %v", err)
	}
	if f.RevisionID != "revB" || f.RevisionTime != 1700000200 || f.Size != int64(len(encB)) || f.link.FileProperties.ActiveRevision.ID != "revB" {
		t.Fatalf("f not refreshed after restore: RevisionID=%q RevisionTime=%d Size=%d", f.RevisionID, f.RevisionTime, f.Size)
	}

	rc, err = c.Download(context.Background(), f)
	if err != nil {
		t.Fatal(err)
	}
	gotB, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(gotB, contentB) {
		t.Fatalf("post-restore download = %q (%v), want contentB", gotB, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(revRequests) == 0 || revRequests[len(revRequests)-1] != "revB" {
		t.Fatalf("revision requests after restore = %v, want revB", revRequests)
	}
	for _, id := range revRequests {
		if id != "revB" {
			t.Fatalf("Download requested stale revision after restore: %v", revRequests)
		}
	}
}

func TestCoreRestoreRevisionErrorsWhenRefreshHasNoActiveRevision(t *testing.T) {
	w := newWorld(t)
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/files/f1/revisions/revB/restore", func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusAccepted)
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			lm := map[string]any{
				"LinkID": "f1", "Type": 2, "State": 1,
				"FileProperties": map[string]any{"ActiveRevision": nil},
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Links": []any{coreLinkEnvelope(lm)}})
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	c.restoreTimeout = -1 // single immediate metadata check
	f := &Node{ShareID: w.shareID, VolumeID: "vol1", LinkID: "f1", Type: NodeTypeFile, RevisionID: "revA"}
	err := c.RestoreRevision(context.Background(), f, "revB")
	if !errors.Is(err, ErrNoActiveRevision) {
		t.Fatalf("err = %v, want ErrNoActiveRevision", err)
	}
	if f.RevisionID != "revA" {
		t.Fatalf("stale node fields overwritten on failed refresh: %+v", f)
	}
}

func TestCoreTrashListV2SiblingsAndBatchOfOneFallback(t *testing.T) {
	w := newWorld(t)
	fileLink := childLink(t, w, "tr-f1", "photo.jpg", NodeTypeFile)
	fileLink["State"] = 2
	// Sibling File carries the size and MIME type; top-level legacy fields are zero.
	fileEnv := coreLinkEnvelope(fileLink)
	fileEnv["File"].(map[string]any)["TotalEncryptedSize"] = 777
	fileEnv["File"].(map[string]any)["MediaType"] = "image/jpeg"

	folderLink := childLink(t, w, "tr-d1", "trashdir", NodeTypeFolder)
	folderLink["State"] = 2
	folderEnv := coreLinkEnvelope(folderLink)
	envByID := map[string]any{"tr-f1": fileEnv, "tr-d1": folderEnv}

	var multiCalls atomic.Int32
	var singleCalls atomic.Int32
	var legacyGetCalls atomic.Int32

	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/trash", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"TrashedLinkIDs":["tr-d1","tr-f1"]}`))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				legacyGetCalls.Add(1)
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var req struct {
				LinkIDs []string `json:"LinkIDs"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if len(req.LinkIDs) > 1 {
				multiCalls.Add(1)
				rw.WriteHeader(http.StatusBadRequest)
				_, _ = rw.Write([]byte(`{"Code":2001,"Error":"batch disabled in test"}`))
				return
			}
			singleCalls.Add(1)
			items := []any{}
			if e, ok := envByID[req.LinkIDs[0]]; ok {
				items = append(items, e)
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Links": items})
		})
		mux.HandleFunc("/drive/shares/", func(rw http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/links/") {
				legacyGetCalls.Add(1)
			}
			rw.WriteHeader(http.StatusNotFound)
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root := &Node{ShareID: w.shareID, VolumeID: "vol1", LinkID: w.rootID, Type: NodeTypeFolder, kr: w.rootKR, hashKey: w.rootHashKey}
	entries, err := c.TrashList(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 || multiCalls.Load() != 1 || singleCalls.Load() != 2 {
		t.Fatalf("entries=%d multi=%d single=%d", len(entries), multiCalls.Load(), singleCalls.Load())
	}
	if legacyGetCalls.Load() != 0 {
		t.Fatalf("deprecated single-link GET routes called %d times", legacyGetCalls.Load())
	}
	byID := map[string]TrashEntry{}
	for _, e := range entries {
		byID[e.LinkID] = e
	}
	fe := byID["tr-f1"]
	if fe.Name != "photo.jpg" || !fe.NameKnown || fe.Size != 777 || fe.MIMEType != "image/jpeg" {
		t.Fatalf("file TrashEntry not populated from sibling File: %+v", fe)
	}
	de := byID["tr-d1"]
	if de.Name != "trashdir" || !de.NameKnown || de.Type != NodeTypeFolder {
		t.Fatalf("folder TrashEntry = %+v", de)
	}
}

func TestCoreUploadTreeOptionsCarryModificationTime(t *testing.T) {
	mtime := time.Date(2025, 3, 14, 9, 26, 53, 0, time.UTC)
	progressCalled := false
	prog := func(done, total int64) { progressCalled = true }

	opts := coreTreeTransferOptions(mtime, prog)
	o := resolveTransferOptions(opts)
	if o.modTime == nil || !o.modTime.Equal(mtime) {
		t.Fatalf("modTime = %v, want %v", o.modTime, mtime)
	}
	if o.progress == nil {
		t.Fatal("progress callback dropped from UploadTree options")
	}
	o.progress(1, 2)
	if !progressCalled {
		t.Fatal("wrapped progress callback not wired")
	}
}

func TestCoreListGuardsAndAnonymousExternalSeparation(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, nil)
	defer srv.Close()
	c := w.newClient(t, srv)
	// These unit calls sign locally without an intervening HTTP Date response;
	// use the same local clock on both sides rather than the HTTP-date offset.
	c.keys.Addresses[w.addrID].Clock = nil
	ctx := context.Background()

	if _, err := c.List(ctx, nil); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("List(nil) err = %v", err)
	}
	if _, err := c.List(ctx, &Node{Type: NodeTypeFile, LinkID: "f"}); !errors.Is(err, ErrNotAFolder) {
		t.Fatalf("List(file) err = %v", err)
	}
	if _, err := c.List(ctx, &Node{Type: NodeTypeFolder, LinkID: "d"}); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("List(unresolved folder) err = %v", err)
	}
	if _, err := c.nodeFromLink(ctx, nil, &api.Link{}); err == nil {
		t.Fatal("nodeFromLink with nil parent must fail cleanly")
	}

	// Passphrase verification must use SignatureEmail (own address), never the
	// name signature key.
	otherPass := crypto.RandomPassphrase(32)
	_, otherArmor, err := crypto.GenerateNodeKey("other", otherPass)
	if err != nil {
		t.Fatal(err)
	}
	otherKR, err := crypto.UnlockNodeKey(otherArmor, otherPass)
	if err != nil {
		t.Fatal(err)
	}
	makeLink := func(name string) (*api.Link, []byte) {
		pass := crypto.RandomPassphrase(32)
		_, nodeArmor, err := crypto.GenerateNodeKey("n", pass)
		if err != nil {
			t.Fatal(err)
		}
		passMsg, err := w.rootKR.EncryptArmored(pass, nil)
		if err != nil {
			t.Fatal(err)
		}
		nameMsg, err := w.rootKR.EncryptArmoredSigned([]byte(name), nil, w.addrKR)
		if err != nil {
			t.Fatal(err)
		}
		return &api.Link{
			LinkID: "child-sep", Type: NodeTypeFile, State: 1,
			Name: nameMsg, NodeKey: nodeArmor, NodePassphrase: passMsg,
			SignatureEmail: w.addrEmail, NameSignatureEmail: w.addrEmail,
		}, pass
	}
	link, pass := makeLink("sep.txt")
	sigByAddr, err := w.addrKR.SignDetached(pass)
	if err != nil {
		t.Fatal(err)
	}
	link.NodePassphraseSignature = sigByAddr
	if _, err := c.nodeFromLink(ctx, &Node{LinkID: w.rootID, kr: w.rootKR, hashKey: w.rootHashKey}, link); err != nil {
		t.Fatalf("passphrase verify used NameSignatureEmail instead of SignatureEmail: %v", err)
	}
	// SignatureEmail is our own address, so a signature from another key must
	// fail even if parent key or external public keys could be consulted.
	otherSig, err := otherKR.SignDetached(pass)
	if err != nil {
		t.Fatal(err)
	}
	link.NodePassphraseSignature = otherSig
	if _, err := c.nodeFromLink(ctx, &Node{LinkID: w.rootID, kr: w.rootKR}, link); !errors.Is(err, ErrCryptoVerification) {
		t.Fatalf("SignatureEmail own address accepted other key signature: %v", err)
	}
}
