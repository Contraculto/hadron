package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

// fakeFolder is the harness-side record of a folder created via the API.
type fakeFolder struct {
	id      string
	kr      *crypto.Keyring
	hashKey []byte
}

// childFolderLink builds an encrypted folder-link payload for a child of a
// parent whose keyring and hash key are known, using the node key material
// from a CreateFolderReq so client and server agree on the folder keyring.
func childFolderLink(t *testing.T, parentKR, addrKR *crypto.Keyring, parentHashKey []byte, id, name, nodeKeyArmor, nodePassphrase, nodeHashKeyMsg, nodePassphraseSig string) (map[string]any, *fakeFolder) {
	t.Helper()
	pass, err := parentKR.DecryptArmored(nodePassphrase)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := crypto.UnlockNodeKey(nodeKeyArmor, pass)
	if err != nil {
		t.Fatal(err)
	}
	nameMsg, err := parentKR.EncryptArmoredSigned([]byte(name), nil, addrKR)
	if err != nil {
		t.Fatal(err)
	}
	hashKey, err := kr.DecryptArmored(nodeHashKeyMsg)
	if err != nil {
		t.Fatal(err)
	}
	link := map[string]any{
		"LinkID": id, "Type": 1, "State": 1,
		"Name": nameMsg, "Hash": crypto.NameHash(name, parentHashKey),
		"NodeKey": nodeKeyArmor, "NodePassphrase": nodePassphrase, "NodePassphraseSignature": nodePassphraseSig,
		"FolderProperties": map[string]any{"NodeHashKey": nodeHashKeyMsg},
	}
	return link, &fakeFolder{id: id, kr: kr, hashKey: hashKey}
}

// childFileLink builds an encrypted file-link payload for conflict tests.
func childFileLink(t *testing.T, parentKR, addrKR *crypto.Keyring, parentHashKey []byte, id, name, addrEmail string) (map[string]any, *Node) {
	t.Helper()
	pass := crypto.RandomPassphrase(32)
	_, armor, err := crypto.GenerateNodeKey("", pass)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := crypto.UnlockNodeKey(armor, pass)
	if err != nil {
		t.Fatal(err)
	}
	passMsg, err := parentKR.EncryptArmored(pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	passSig, err := addrKR.SignDetached(pass)
	if err != nil {
		t.Fatal(err)
	}
	nameMsg, err := parentKR.EncryptArmoredSigned([]byte(name), nil, addrKR)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := crypto.GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	ckp, err := sk.ArmorKeyPacketBase64(kr)
	if err != nil {
		t.Fatal(err)
	}
	link := map[string]any{
		"LinkID": id, "ParentLinkID": "", "Type": 2, "State": 1, "Size": 1,
		"Name": nameMsg, "Hash": crypto.NameHash(name, parentHashKey),
		"NodeKey": armor, "NodePassphrase": passMsg, "NodePassphraseSignature": passSig,
		"SignatureEmail":     addrEmail,
		"NameSignatureEmail": addrEmail,
		"MIMEType":           "text/plain",
		"FileProperties": map[string]any{
			"ContentKeyPacket": ckp,
			"ActiveRevision":   map[string]any{"ID": id + "-rev", "Size": 1, "CreateTime": 1700000000, "State": 1},
		},
	}
	node := &Node{
		ShareID: "", LinkID: id, Name: name, Type: NodeTypeFile,
		kr: kr,
		link: &api.Link{
			LinkID:         id,
			FileProperties: &api.FileProperties{ContentKeyPacket: ckp},
		},
	}
	return link, node
}

// treeWorld is a stateful mock server that serves folder children, creates
// folders and files, and accepts blocks/revision commits.
type treeWorld struct {
	*world
	mu       sync.Mutex
	folders  map[string]*fakeFolder      // linkID -> folder material
	children map[string][]map[string]any // linkID -> link payloads
	files    map[string]string           // linkID -> name
	created  []string                    // folder names in creation order
	nextID   int
}

func newTreeWorld(t *testing.T) *treeWorld {
	t.Helper()
	w := newWorld(t)
	tw := &treeWorld{
		world:    w,
		folders:  map[string]*fakeFolder{},
		children: map[string][]map[string]any{},
		files:    map[string]string{},
	}
	tw.folders[w.rootID] = &fakeFolder{id: w.rootID, kr: w.rootKR, hashKey: w.rootHashKey}
	return tw
}

func (tw *treeWorld) server(t *testing.T) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = coreWorldServer(t, tw.world, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/", func(rw http.ResponseWriter, r *http.Request) {
			tw.mu.Lock()
			defer tw.mu.Unlock()
			rest := strings.TrimPrefix(r.URL.Path, "/drive/v2/volumes/vol1/folders/")
			id := strings.TrimSuffix(rest, "/children")
			if id == rest || id == "" {
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			var ids []string
			for _, l := range tw.children[id] {
				if lid, ok := l["LinkID"].(string); ok {
					ids = append(ids, lid)
				}
			}
			_, _ = rw.Write(coreChildrenJSON(t, ids, nil, false))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/folders", func(rw http.ResponseWriter, r *http.Request) {
			tw.mu.Lock()
			defer tw.mu.Unlock()
			if r.Method != http.MethodPost {
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var req api.CreateFolderReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			tw.nextID++
			id := fmt.Sprintf("f%d", tw.nextID)
			parent := tw.folders[req.ParentLinkID]
			if parent == nil {
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			name, err := parent.kr.DecryptArmored(req.Name)
			if err != nil {
				rw.WriteHeader(http.StatusBadRequest)
				return
			}
			link, ff := childFolderLink(t, parent.kr, tw.addrKR, parent.hashKey, id, string(name), req.NodeKey, req.NodePassphrase, req.NodeHashKey, req.NodePassphraseSignature)
			link["SignatureEmail"] = tw.addrEmail
			link["NameSignatureEmail"] = tw.addrEmail
			tw.folders[id] = ff
			tw.children[req.ParentLinkID] = append(tw.children[req.ParentLinkID], link)
			tw.created = append(tw.created, string(name))
			resp, _ := json.Marshal(map[string]any{"Code": 1000, "Folder": map[string]any{"ID": id}})
			_, _ = rw.Write(resp)
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			tw.mu.Lock()
			byID := map[string]map[string]any{}
			for _, list := range tw.children {
				for _, l := range list {
					if lid, ok := l["LinkID"].(string); ok {
						byID[lid] = l
					}
				}
			}
			tw.mu.Unlock()
			coreLinksPostHandler(t, byID, true)(rw, r)
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/links/", func(rw http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/verification") {
				_, _ = rw.Write(verificationPayload())
				return
			}
			rw.WriteHeader(http.StatusNotFound)
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/files", func(rw http.ResponseWriter, r *http.Request) {
			tw.mu.Lock()
			defer tw.mu.Unlock()
			if r.Method != http.MethodPost {
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			var req api.CreateFileReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			tw.nextID++
			id := fmt.Sprintf("file%d", tw.nextID)
			revID := id + "rev"
			parent := tw.folders[req.ParentLinkID]
			if parent == nil {
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			name, _ := parent.kr.DecryptArmored(req.Name)
			tw.files[id] = string(name)
			resp, _ := json.Marshal(map[string]any{"Code": 1000, "File": map[string]any{"ID": id, "RevisionID": revID}})
			_, _ = rw.Write(resp)
		})
		// Serve both the worktree's legacy draft-revision/commit paths and Xfer's
		// v2 draft-revision/commit paths so these mocks pass before and after merge.
		mux.HandleFunc("/drive/v2/volumes/vol1/files/", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/revisions") {
				_, _ = rw.Write([]byte(`{"Code":1000,"Revision":{"ID":"newrev"}}`))
				return
			}
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
		mux.HandleFunc("/drive/blocks", func(rw http.ResponseWriter, r *http.Request) {
			var req api.BlockUploadReq
			_ = json.NewDecoder(r.Body).Decode(&req)
			links := make([]map[string]any, len(req.BlockList))
			for i := range req.BlockList {
				links[i] = map[string]any{"Index": req.BlockList[i].Index, "Token": "tok", "BareURL": srv.URL + "/block-upload"}
			}
			resp, _ := json.Marshal(map[string]any{"Code": 1000, "UploadLinks": links})
			_, _ = rw.Write(resp)
		})
		mux.HandleFunc("/block-upload", func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusOK)
		})
		mux.HandleFunc("/drive/shares/"+tw.shareID+"/files/", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/revisions") {
				_, _ = rw.Write([]byte(`{"Code":1000,"Revision":{"ID":"newrev"}}`))
				return
			}
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
	})
	return srv
}

// writeTree creates a local directory tree from map[relativePath]content.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(abs, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestUploadTreeCreatesFoldersAndUploads(t *testing.T) {
	tw := newTreeWorld(t)
	srv := tw.server(t)
	defer srv.Close()

	local := writeTree(t, map[string]string{
		"top.txt":        "a",
		"sub/inner.txt":  "bb",
		"sub/deep/x.txt": "ccc",
	})

	c := tw.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var progress []TreeProgress
	res, err := c.UploadTree(context.Background(), root, local, TreeOptions{
		Progress: func(p TreeProgress) { progress = append(progress, p) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Uploaded) != 3 || len(res.Failed) != 0 || len(res.Skipped) != 0 {
		t.Fatalf("result = %+v", res)
	}
	tw.mu.Lock()
	created := append([]string(nil), tw.created...)
	tw.mu.Unlock()
	if len(created) != 2 || created[0] != "sub" || created[1] != "deep" {
		t.Fatalf("created = %v", created)
	}
	if len(progress) == 0 {
		t.Fatal("no progress callbacks")
	}
	last := progress[len(progress)-1]
	if last.FilesTotal != 3 || last.BytesTotal != 6 {
		t.Fatalf("progress totals = %+v", last)
	}
}

func TestUploadTreePerFileFailureContinues(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("chmod 0o000 does not block root")
	}
	tw := newTreeWorld(t)
	srv := tw.server(t)
	defer srv.Close()

	local := writeTree(t, map[string]string{
		"ok.txt": "fine",
	})
	gone := filepath.Join(local, "gone.txt")
	if err := os.WriteFile(gone, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(gone, 0o000); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := os.Chmod(gone, 0o644); err != nil {
			t.Errorf("restore chmod: %v", err)
		}
	}()

	c := tw.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.UploadTree(context.Background(), root, local, TreeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Uploaded) != 1 || len(res.Failed) != 1 || len(res.Err) != 1 {
		t.Fatalf("result = %+v", res)
	}
}

func TestUploadTreeConflictDefaultsToSkip(t *testing.T) {
	tw := newTreeWorld(t)
	link, _ := childFileLink(t, tw.rootKR, tw.addrKR, tw.rootHashKey, "dup1", "dup.txt", tw.addrEmail)
	tw.children[tw.rootID] = append(tw.children[tw.rootID], link)
	srv := tw.server(t)
	defer srv.Close()

	local := writeTree(t, map[string]string{"dup.txt": "new", "fresh.txt": "f"})
	c := tw.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	res, err := c.UploadTree(context.Background(), root, local, TreeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 1 || res.Skipped[0] != "dup.txt" {
		t.Fatalf("skipped = %v", res.Skipped)
	}
	if len(res.Uploaded) != 1 || res.Uploaded[0] != "fresh.txt" {
		t.Fatalf("uploaded = %v", res.Uploaded)
	}
}

func TestUploadTreeConflictPromptOnceOverwrite(t *testing.T) {
	tw := newTreeWorld(t)
	link, _ := childFileLink(t, tw.rootKR, tw.addrKR, tw.rootHashKey, "dup1", "dup.txt", tw.addrEmail)
	tw.children[tw.rootID] = append(tw.children[tw.rootID], link)
	srv := tw.server(t)
	defer srv.Close()

	local := writeTree(t, map[string]string{"dup.txt": "new"})
	c := tw.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	var got []string
	res, err := c.UploadTree(context.Background(), root, local, TreeOptions{
		OnConflictPrompt: func(paths []string) (ConflictAction, error) {
			calls++
			got = paths
			return OverwriteRevision, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("prompt calls = %d, want 1", calls)
	}
	if len(got) != 1 || got[0] != "dup.txt" {
		t.Fatalf("prompt paths = %v", got)
	}
	if len(res.Uploaded) != 1 || len(res.Skipped) != 0 {
		t.Fatalf("result = %+v", res)
	}
}

func TestUploadTreeConflictPromptErrorAborts(t *testing.T) {
	tw := newTreeWorld(t)
	link, _ := childFileLink(t, tw.rootKR, tw.addrKR, tw.rootHashKey, "dup1", "dup.txt", tw.addrEmail)
	tw.children[tw.rootID] = append(tw.children[tw.rootID], link)
	srv := tw.server(t)
	defer srv.Close()

	local := writeTree(t, map[string]string{"dup.txt": "new", "fresh.txt": "f"})
	c := tw.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wantErr := fmt.Errorf("user aborted")
	_, err = c.UploadTree(context.Background(), root, local, TreeOptions{
		OnConflictPrompt: func(paths []string) (ConflictAction, error) {
			return SkipExisting, wantErr
		},
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("err = %v, want %v", err, wantErr)
	}
	tw.mu.Lock()
	uploads := len(tw.files)
	tw.mu.Unlock()
	if uploads != 0 {
		t.Fatalf("%d files uploaded despite abort", uploads)
	}
}

func TestUploadTreeCancelAborts(t *testing.T) {
	tw := newTreeWorld(t)
	srv := tw.server(t)
	defer srv.Close()

	big := bytes.Repeat([]byte("x"), 1024)
	local := writeTree(t, map[string]string{"a.bin": string(big), "b.bin": string(big)})
	c := tw.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // cancel immediately
	_, err = c.UploadTree(ctx, root, local, TreeOptions{})
	if err == nil {
		t.Fatal("expected cancellation error")
	}
}
