package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/Contraculto/hadron/crypto"
)

func xferMoveFixture(t *testing.T, w *world) (map[string]any, *crypto.SessionKey, *crypto.SessionKey, []byte) {
	t.Helper()
	link := childLink(t, w, "f1", "old.txt", NodeTypeFile)
	oldNameSk, err := w.rootKR.SessionKeyFromArmored(link["Name"].(string))
	if err != nil {
		t.Fatal(err)
	}
	origPassSk, err := w.rootKR.SessionKeyFromArmored(link["NodePassphrase"].(string))
	if err != nil {
		t.Fatal(err)
	}
	origPass, err := w.rootKR.DecryptArmored(link["NodePassphrase"].(string))
	if err != nil {
		t.Fatal(err)
	}
	return link, oldNameSk, origPassSk, origPass
}

func TestMoveBatchRouteSessionKeyReuseAndFields(t *testing.T) {
	w := newWorld(t)
	link, oldNameSk, oldPassSk, origPass := xferMoveFixture(t, w)
	link["Hash"] = crypto.NameHash("old.txt", w.rootHashKey)
	_, destKR := makeFolderLink(t, w, "dest1", "dest")
	destPassHash := crypto.RandomPassphrase(32)

	var gotPath, gotMethod string
	var gotBody map[string]any
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "f1"))
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(link), true))
		mux.HandleFunc("/drive/volumes/", func(rw http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotMethod = r.Method
			b, _ := io.ReadAll(r.Body)
			if err := json.Unmarshal(b, &gotBody); err != nil {
				t.Errorf("decode move body: %v", err)
			}
			xferWriteJSON(rw, map[string]any{
				"Code": 1000,
				"Responses": []map[string]any{{
					"LinkID":   "f1",
					"Response": map[string]any{"Code": 1000},
				}},
			})
		})
	})
	defer srv.Close()

	c := xferNewClient(t, w, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	nodes, err := c.List(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	dest := &Node{
		LinkID: "dest1", ShareID: w.shareID, VolumeID: "vol1", Type: NodeTypeFolder,
		kr: destKR, hashKey: destPassHash,
	}
	n, err := c.Move(context.Background(), nodes[0], dest)
	if err != nil {
		t.Fatalf("Move: %v", err)
	}

	if gotMethod != http.MethodPut || gotPath != "/drive/volumes/vol1/links/move-multiple" {
		t.Fatalf("move request = %s %s, want PUT /drive/volumes/vol1/links/move-multiple", gotMethod, gotPath)
	}
	if gotBody["ParentLinkID"] != "dest1" || gotBody["NameSignatureEmail"] != w.addrEmail {
		t.Fatalf("batch top fields = %v", gotBody)
	}
	if sigEmail, present := gotBody["SignatureEmail"]; present && sigEmail != nil {
		t.Fatalf("user-owned SignatureEmail must be omitted/null, got %v", sigEmail)
	}
	linksArr, ok := gotBody["Links"].([]any)
	if !ok || len(linksArr) != 1 {
		t.Fatalf("Links = %v", gotBody["Links"])
	}
	item := linksArr[0].(map[string]any)
	if item["LinkID"] != "f1" || item["Hash"] != crypto.NameHash("old.txt", destPassHash) || item["OriginalHash"] != crypto.NameHash("old.txt", w.rootHashKey) {
		t.Fatalf("item hashes/link = %v", item)
	}
	if cv, present := item["ContentHash"]; !present || cv != nil {
		t.Fatalf("ContentHash must be present as null, got %v present=%v", cv, present)
	}
	if _, present := item["NodePassphraseSignature"]; present {
		t.Fatalf("NodePassphraseSignature should be omitted for user-owned links: %v", item)
	}

	// Name reuses original session key and decrypts to same name under new parent.
	newNameSk, err := destKR.SessionKeyFromArmored(item["Name"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(oldNameSk.Key, newNameSk.Key) {
		t.Fatal("Move did not reuse original Name session key")
	}
	namePlain, err := destKR.DecryptArmored(item["Name"].(string))
	if err != nil || string(namePlain) != "old.txt" {
		t.Fatalf("moved name = %q, err=%v", namePlain, err)
	}

	// Passphrase rewrap reuses original passphrase session key.
	newPassSk, err := destKR.SessionKeyFromArmored(item["NodePassphrase"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(oldPassSk.Key, newPassSk.Key) {
		t.Fatal("Move did not reuse original passphrase session key")
	}
	newPass, err := destKR.DecryptArmored(item["NodePassphrase"].(string))
	if err != nil || !bytes.Equal(newPass, origPass) {
		t.Fatalf("moved passphrase = %x, err=%v", newPass, err)
	}

	if n.ParentLinkID != "dest1" || n.link.ParentLinkID != "dest1" || n.link.Name != item["Name"] || n.link.NodePassphrase != item["NodePassphrase"] {
		t.Fatalf("node not updated in place: %+v", n)
	}
}

func TestMoveBatchErrorsMapping(t *testing.T) {
	w := newWorld(t)
	link, _, _, _ := xferMoveFixture(t, w)
	_, destKR := makeFolderLink(t, w, "dest1", "dest")

	for _, tc := range []struct {
		name      string
		status    int
		respBody  map[string]any
		wantIs    error
		wantNotIs error
		wantBatch bool
	}{
		{
			name:     "per-link 2500 maps to ErrNameConflict",
			status:   http.StatusOK,
			respBody: map[string]any{"Code": 1000, "Responses": []map[string]any{{"LinkID": "f1", "Response": map[string]any{"Code": 2500, "Error": "exists"}}}},
			wantIs:   ErrNameConflict,
		},
		{
			name:      "per-link 2000 is not ErrNodeOutOfSync",
			status:    http.StatusOK,
			respBody:  map[string]any{"Code": 1000, "Responses": []map[string]any{{"LinkID": "f1", "Response": map[string]any{"Code": 2000, "Error": "INVALID_REQUIREMENTS"}}}},
			wantNotIs: ErrNodeOutOfSync,
		},
		{
			name:      "top-level 2000 is not ErrNodeOutOfSync",
			status:    http.StatusUnprocessableEntity,
			respBody:  map[string]any{"Code": 2000, "Error": "INVALID_REQUIREMENTS"},
			wantNotIs: ErrNodeOutOfSync,
		},
		{
			name:     "top-level 2500 maps to ErrNameConflict",
			status:   http.StatusConflict,
			respBody: map[string]any{"Code": 2500, "Error": "exists"},
			wantIs:   ErrNameConflict,
		},
		{
			name:      "per-link other code returns BatchItemError",
			status:    http.StatusOK,
			respBody:  map[string]any{"Code": 1000, "Responses": []map[string]any{{"LinkID": "f1", "Response": map[string]any{"Code": 2511, "Error": "incompatible"}}}},
			wantBatch: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
				mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "f1"))
				mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(link), true))
				mux.HandleFunc("/drive/volumes/vol1/links/move-multiple", func(rw http.ResponseWriter, r *http.Request) {
					rw.WriteHeader(tc.status)
					xferWriteJSON(rw, tc.respBody)
				})
			})
			defer srv.Close()
			c := xferNewClient(t, w, srv)
			root, err := c.Root(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			nodes, err := c.List(context.Background(), root)
			if err != nil {
				t.Fatal(err)
			}
			dest := &Node{LinkID: "dest1", VolumeID: "vol1", Type: NodeTypeFolder, kr: destKR, hashKey: crypto.RandomPassphrase(32)}
			_, err = c.Move(context.Background(), nodes[0], dest)
			if err == nil {
				t.Fatal("expected Move error")
			}
			if tc.wantIs != nil && !errors.Is(err, tc.wantIs) {
				t.Fatalf("err = %v, want errors.Is %v", err, tc.wantIs)
			}
			if tc.wantNotIs != nil && errors.Is(err, tc.wantNotIs) {
				t.Fatalf("err = %v, must NOT match %v", err, tc.wantNotIs)
			}
			if tc.wantBatch {
				var berr *BatchItemError
				if !errors.As(err, &berr) || berr.Code != 2511 {
					t.Fatalf("err = %v, want BatchItemError code 2511", err)
				}
			}
		})
	}
}
