package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/crypto"
)

func TestRenameReusesSessionKey(t *testing.T) {
	w := newWorld(t)
	link := childLink(t, w, "f1", "old.txt", NodeTypeFile)
	oldNameSk, err := w.rootKR.SessionKeyFromArmored(link["Name"].(string))
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]any
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "f1"))
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(link), true))
		mux.HandleFunc("/drive/v2/volumes/vol1/links/f1/rename", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPut {
				t.Errorf("rename method = %s, want PUT", r.Method)
			}
			body, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(body, &got); err != nil {
				t.Errorf("decode body: %v", err)
			}
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.List(context.Background(), root)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("list: %v (%d nodes)", err, len(nodes))
	}
	n, err := c.Rename(context.Background(), nodes[0], "new.txt")
	if err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if n.Name != "new.txt" {
		t.Fatalf("node name = %q", n.Name)
	}

	name, err := w.rootKR.DecryptArmored(got["Name"].(string))
	if err != nil {
		t.Fatalf("decrypt sent name: %v", err)
	}
	if string(name) != "new.txt" {
		t.Fatalf("sent name = %q, want new.txt", name)
	}
	if want := crypto.NameHash("new.txt", w.rootHashKey); got["Hash"] != want {
		t.Fatalf("Hash = %v, want %s", got["Hash"], want)
	}
	if want := crypto.NameHash("old.txt", w.rootHashKey); got["OriginalHash"] != want {
		t.Fatalf("OriginalHash = %v, want %s", got["OriginalHash"], want)
	}
	if got["NameSignatureEmail"] != w.addrEmail {
		t.Fatalf("NameSignatureEmail = %v", got["NameSignatureEmail"])
	}
	newNameSk, err := w.rootKR.SessionKeyFromArmored(got["Name"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(oldNameSk.Key, newNameSk.Key) {
		t.Fatal("Rename generated a fresh name session key instead of reusing the link's")
	}
}

func TestMoveOutOfSyncOnCode2000(t *testing.T) {
	w := newWorld(t)
	link := childLink(t, w, "f1", "old.txt", NodeTypeFile)
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "f1"))
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(link), true))
		mux.HandleFunc("PUT /drive/volumes/vol1/links/move-multiple", func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = rw.Write([]byte(`{"Code":2000,"Error":"INVALID_REQUIREMENTS","Details":{}}`))
		})
		mux.HandleFunc("PUT /drive/v2/volumes/vol1/links/f1/rename", func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = rw.Write([]byte(`{"Code":2000,"Error":"INVALID_REQUIREMENTS","Details":{}}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.List(context.Background(), root)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("list: %v", err)
	}
	_, err = c.Move(context.Background(), nodes[0], root)
	if errors.Is(err, ErrNodeOutOfSync) || errors.Is(err, ErrNameConflict) {
		t.Fatalf("Move code 2000 mapped to out-of-sync/conflict sentinel: %v", err)
	}
	var apiErr *api.Error
	if !errors.As(err, &apiErr) || apiErr.Code != 2000 {
		t.Fatalf("Move underlying *api.Error code 2000 not preserved: %v", err)
	}
	if _, rerr := c.Rename(context.Background(), nodes[0], "other.txt"); !errors.Is(rerr, ErrNodeOutOfSync) {
		t.Fatalf("Rename code 2000 err = %v, want ErrNodeOutOfSync", rerr)
	}
}

func TestMoveUsesMoveMultipleAndReusesSessionKeys(t *testing.T) {
	w := newWorld(t)
	link := childLink(t, w, "f1", "old.txt", NodeTypeFile)
	link["Hash"] = crypto.NameHash("old.txt", w.rootHashKey)
	origPassSK, err := w.rootKR.SessionKeyFromArmored(link["NodePassphrase"].(string))
	if err != nil {
		t.Fatal(err)
	}
	origNameSK, err := w.rootKR.SessionKeyFromArmored(link["Name"].(string))
	if err != nil {
		t.Fatal(err)
	}
	origPass, err := w.rootKR.DecryptArmored(link["NodePassphrase"].(string))
	if err != nil {
		t.Fatal(err)
	}

	_, destKR := makeFolderLink(t, w, "dest1", "dest")
	var got []map[string]any
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "f1"))
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(link), true))
		mux.HandleFunc("PUT /drive/volumes/", func(rw http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/links/move-multiple") {
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			var req map[string]any
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode move body: %v", err)
			}
			got = append(got, req)
			_ = json.NewEncoder(rw).Encode(map[string]any{
				"Code": 1000,
				"Responses": []any{
					map[string]any{"LinkID": "f1", "Response": map[string]any{"Code": 1000}},
				},
			})
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.List(context.Background(), root)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("list: %v", err)
	}
	destHashKey := crypto.RandomPassphrase(32)
	dest := &Node{
		LinkID: "dest1", ShareID: w.shareID, VolumeID: "vol2", Type: NodeTypeFolder,
		kr: destKR, hashKey: destHashKey,
	}
	n, err := c.Move(context.Background(), nodes[0], dest)
	if err != nil {
		t.Fatalf("Move A->dest: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("move calls = %d, want 1", len(got))
	}
	item, ok := got[0]["Links"].([]any)[0].(map[string]any)
	if !ok {
		t.Fatalf("move Links[0] malformed: %v", got[0])
	}
	if got[0]["ParentLinkID"] != "dest1" || got[0]["NameSignatureEmail"] != w.addrEmail {
		t.Fatalf("move top-level fields = %v", got[0])
	}
	if _, present := got[0]["SignatureEmail"]; present {
		t.Fatalf("user-owned move body must omit SignatureEmail: %v", got[0])
	}
	if ch, present := item["ContentHash"]; !present || ch != nil {
		t.Fatalf("move ContentHash must be explicit null: %v (present=%v)", ch, present)
	}
	for _, absent := range []string{"SignatureEmail", "NodePassphraseSignature", "ContentKeyPacket"} {
		if _, present := item[absent]; present {
			t.Fatalf("move item unexpectedly contains %s", absent)
		}
	}
	if n.ParentLinkID != "dest1" || n.VolumeID != "vol2" || n.link.ParentLinkID != "dest1" || n.link.Hash != item["Hash"] {
		t.Fatalf("node not updated after Move: %+v", n)
	}
	newPassSK, err := destKR.SessionKeyFromArmored(item["NodePassphrase"].(string))
	if err != nil || !bytes.Equal(newPassSK.Key, origPassSK.Key) {
		t.Fatalf("passphrase session key was not reused: %v", err)
	}
	newNameSK, err := destKR.SessionKeyFromArmored(item["Name"].(string))
	if err != nil || !bytes.Equal(newNameSK.Key, origNameSK.Key) {
		t.Fatalf("name session key was not reused: %v", err)
	}
	plainName, err := destKR.DecryptArmored(item["Name"].(string))
	if err != nil || string(plainName) != "old.txt" {
		t.Fatalf("decrypted moved name = %q, %v", plainName, err)
	}
	plainPass, err := destKR.DecryptArmored(item["NodePassphrase"].(string))
	if err != nil || !bytes.Equal(plainPass, origPass) {
		t.Fatalf("decrypted moved passphrase mismatch: %v", err)
	}
	if item["OriginalHash"] != crypto.NameHash("old.txt", w.rootHashKey) ||
		item["Hash"] != crypto.NameHash("old.txt", destHashKey) {
		t.Fatalf("move hashes = %v / %v", item["OriginalHash"], item["Hash"])
	}

	// Second consecutive move back to root must succeed using updated link fields.
	n2, err := c.Move(context.Background(), n, root)
	if err != nil || n2.ParentLinkID != w.rootID || len(got) != 2 {
		t.Fatalf("second consecutive Move failed: parent=%s calls=%d err=%v", n.ParentLinkID, len(got), err)
	}
	if got[1]["ParentLinkID"] != w.rootID {
		t.Fatalf("second move ParentLinkID = %v, want %s", got[1]["ParentLinkID"], w.rootID)
	}
}

func TestRenameAndMoveConflictAndInvalidInputs(t *testing.T) {
	w := newWorld(t)
	link := childLink(t, w, "f1", "old.txt", NodeTypeFile)
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "f1"))
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(link), true))
		mux.HandleFunc("/drive/v2/volumes/vol1/links/f1/rename", func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = rw.Write([]byte(`{"Code":2500,"Error":"Duplicate name"}`))
		})
		mux.HandleFunc("PUT /drive/volumes/vol1/links/move-multiple", func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = rw.Write([]byte(`{"Code":2500,"Error":"Duplicate name"}`))
		})
	})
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
	_, err = c.Rename(context.Background(), nodes[0], "other.txt")
	if !errors.Is(err, ErrNameConflict) {
		t.Fatalf("rename 2500 err = %v, want ErrNameConflict", err)
	}
	var apiErr *api.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("rename conflict lost *api.Error: %v", err)
	}
	if _, err := c.Rename(context.Background(), nodes[0], "../escape"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("Rename traversal err = %v, want ErrInvalidName", err)
	}
	if _, err := c.Move(context.Background(), nodes[0], root); !errors.Is(err, ErrNameConflict) {
		t.Fatalf("Move 2500 err = %v, want ErrNameConflict", err)
	}
	if _, err := c.Move(context.Background(), nil, root); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("Move(nil) err = %v", err)
	}
	if _, err := c.Rename(context.Background(), nil, "x"); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("Rename(nil) err = %v", err)
	}
	unresolved := &Node{LinkID: "x", Type: NodeTypeFile, passphrase: []byte("pw")}
	if _, err := c.Move(context.Background(), unresolved, root); err == nil {
		t.Fatal("Move without parentKR must fail")
	}
}

func TestRevisionsParsesHistory(t *testing.T) {
	w := newWorld(t)
	link := childLink(t, w, "f1", "a.txt", NodeTypeFile)
	link["FileProperties"] = map[string]any{
		"ActiveRevision": map[string]any{"ID": "rev2", "State": 1},
	}
	restoredLink := cloneMap(link)
	restoredLink["FileProperties"] = map[string]any{
		"ActiveRevision": map[string]any{"ID": "rev1", "State": 1, "Size": 90, "CreateTime": 1700000100},
	}
	restored := false
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "f1"))
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			if restored {
				coreLinksPostHandler(t, coreLinksByID(restoredLink), true)(rw, r)
				return
			}
			coreLinksPostHandler(t, coreLinksByID(link), true)(rw, r)
		})
		mux.HandleFunc("GET /drive/v2/volumes/vol1/files/f1/revisions", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"Revisions":[
				{"ID":"rev2","Size":130,"CreateTime":1700000200,"State":1},
				{"ID":"rev1","Size":90,"CreateTime":1700000100,"State":2},
				{"ID":"draft0","Size":10,"CreateTime":1700000300,"State":0}
			]}`))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/files/f1/revisions/rev1/restore", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("restore method = %s, want POST", r.Method)
			}
			restored = true
			rw.WriteHeader(http.StatusAccepted)
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.List(context.Background(), root)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("list: %v", err)
	}
	revs, err := c.Revisions(context.Background(), nodes[0])
	if err != nil {
		t.Fatalf("Revisions: %v", err)
	}
	if len(revs) != 2 {
		t.Fatalf("revisions = %+v", revs)
	}
	if !revs[0].Current || revs[0].State != RevisionActive {
		t.Fatalf("newest = %+v, want current", revs[0])
	}
	if revs[1].Current || revs[1].State != RevisionObsolete || revs[1].CreateTime != 1700000100 {
		t.Fatalf("older = %+v", revs[1])
	}
	if err := c.RestoreRevision(context.Background(), nodes[0], "rev1"); err != nil {
		t.Fatalf("RestoreRevision: %v", err)
	}
	if nodes[0].RevisionID != "rev1" {
		t.Fatalf("node RevisionID after restore = %q, want rev1", nodes[0].RevisionID)
	}
	// Restoring the current revision must be rejected locally.
	if err := c.RestoreRevision(context.Background(), nodes[0], ""); err == nil {
		t.Fatal("want error for empty revision ID")
	}
}

func TestTrashListDecryptsNames(t *testing.T) {
	w := newWorld(t)

	// A trashed folder (child of root) and a trashed file inside it. The
	// child's name is encrypted to the folder's keyring, so the folder is built
	// by hand here instead of with childLink.
	nodePass := crypto.RandomPassphrase(32)
	nodeKR, nodeArmor, err := crypto.GenerateNodeKey("d1", nodePass)
	if err != nil {
		t.Fatal(err)
	}
	hmm := crypto.RandomPassphrase(32)
	hashKeyMsg, err := nodeKR.EncryptArmored(hmm, nil)
	if err != nil {
		t.Fatal(err)
	}
	passMsg, err := w.rootKR.EncryptArmored(nodePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	nameMsg, err := w.rootKR.EncryptArmored([]byte("photos"), nil)
	if err != nil {
		t.Fatal(err)
	}
	folderLink := map[string]any{
		"LinkID": "d1", "ParentLinkID": w.rootID, "Type": NodeTypeFolder, "State": 2,
		"Name": nameMsg, "NodeKey": nodeArmor, "NodePassphrase": passMsg,
		"FolderProperties": map[string]any{"NodeHashKey": hashKeyMsg},
	}

	childNameMsg, err := nodeKR.EncryptArmored([]byte("cat.jpg"), nil)
	if err != nil {
		t.Fatal(err)
	}
	childPass := crypto.RandomPassphrase(32)
	_, childArmor, err := crypto.GenerateNodeKey("cat", childPass)
	if err != nil {
		t.Fatal(err)
	}
	childPassMsg, err := nodeKR.EncryptArmored(childPass, nil)
	if err != nil {
		t.Fatal(err)
	}
	childLink := map[string]any{
		"LinkID": "f1", "ParentLinkID": "d1", "Type": NodeTypeFile, "State": 2,
		"Name": childNameMsg, "Size": 42, "MIMEType": "image/jpeg",
		"NodeKey": childArmor, "NodePassphrase": childPassMsg,
		"FileProperties": map[string]any{"ActiveRevision": map[string]any{"ID": "r1", "Size": 42}},
	}

	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/trash", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"TrashedLinkIDs":["d1","f1"]}`))
		})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, map[string]map[string]any{
			"d1": folderLink, "f1": childLink,
		}, true))
		mux.HandleFunc("/drive/v2/volumes/vol1/trash/restore_multiple", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1001,"Responses":[
				{"LinkID":"d1","Response":{"Code":1000}},
				{"LinkID":"f1","Response":{"Code":2511,"Error":"Cannot restore active files"}}
			]}`))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/trash/delete_multiple", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				t.Errorf("delete method = %s, want POST", r.Method)
			}
			_, _ = rw.Write([]byte(`{"Code":1001,"Responses":[{"LinkID":"f1","Response":{"Code":1000}}]}`))
		})
		mux.HandleFunc("/drive/volumes/vol1/trash", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodDelete {
				t.Errorf("empty trash method = %s, want DELETE", r.Method)
			}
			_, _ = rw.Write([]byte(`{"Code":1000}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	entries, err := c.TrashList(context.Background(), root)
	if err != nil {
		t.Fatalf("TrashList: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries = %+v", entries)
	}
	byID := map[string]TrashEntry{}
	for _, e := range entries {
		byID[e.LinkID] = e
	}
	if e := byID["d1"]; !e.NameKnown || e.Name != "photos" || e.Type != NodeTypeFolder {
		t.Fatalf("folder entry = %+v", e)
	}
	if e := byID["f1"]; !e.NameKnown || e.Name != "cat.jpg" || e.Size != 42 || e.MIMEType != "image/jpeg" {
		t.Fatalf("file entry = %+v", e)
	}

	results, err := c.Restore(context.Background(), "vol1", "d1", "f1")
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v", results)
	}
	if results[0].Err != nil {
		t.Fatalf("restore d1 = %v", results[0].Err)
	}
	if results[1].Err == nil || !strings.Contains(results[1].Err.Error(), "Cannot restore") {
		t.Fatalf("restore f1 = %v, want a per-link error", results[1].Err)
	}

	results, err = c.DeletePermanently(context.Background(), "vol1", "f1")
	if err != nil {
		t.Fatalf("DeletePermanently: %v", err)
	}
	if len(results) != 1 || results[0].Err != nil {
		t.Fatalf("results = %+v", results)
	}

	if err := c.EmptyTrash(context.Background(), "vol1"); err != nil {
		t.Fatalf("EmptyTrash: %v", err)
	}
}

func TestTrashListUnreachableParent(t *testing.T) {
	w := newWorld(t)
	byID := map[string]map[string]any{
		"orphan1": {"LinkID": "orphan1", "ParentLinkID": "gone", "Type": 2, "State": 2, "Name": "x", "Size": 1},
	}
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/trash", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"TrashedLinkIDs":["orphan1"]}`))
		})
		// Parent "gone" is absent from byID so batch-of-1 POST /links returns Links:[].
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, byID, true))
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	entries, err := c.TrashList(context.Background(), root)
	if err != nil {
		t.Fatalf("TrashList: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries = %+v", entries)
	}
	if entries[0].NameKnown || entries[0].LinkID != "orphan1" {
		t.Fatalf("entry = %+v, want an unknown-name entry", entries[0])
	}
}
