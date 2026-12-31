package drive

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/Contraculto/hadron/crypto"
)

// TestCreateFolderRoundTrip captures the create-folder request and checks
// the whole crypto chain: passphrase unlocks the node key, the node key
// unlocks the hash key, the hash key produces the request Hash, and the
// name decrypts with the parent's keyring.
func TestCreateFolderRoundTrip(t *testing.T) {
	w := newWorld(t)

	var createReq map[string]any
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&createReq)
			_, _ = rw.Write([]byte(`{"Code":1000,"Folder":{"ID":"folder1"}}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	node, err := c.CreateFolder(context.Background(), root, "pics")
	if err != nil {
		t.Fatal(err)
	}
	if node.LinkID != "folder1" || node.Name != "pics" || node.Type != NodeTypeFolder {
		t.Fatalf("node = %+v", node)
	}
	if createReq["ParentLinkID"] != w.rootID {
		t.Errorf("ParentLinkID = %v", createReq["ParentLinkID"])
	}
	if createReq["SignatureEmail"] != w.addrEmail {
		t.Errorf("SignatureEmail = %v, want %q", createReq["SignatureEmail"], w.addrEmail)
	}
	if _, present := createReq["SignatureAddress"]; present {
		t.Errorf("SignatureAddress should be omitted on v2 create folder: %v", createReq)
	}

	// Passphrase (encrypted to the parent KR) unlocks the node key.
	pass, err := w.rootKR.DecryptArmored(createReq["NodePassphrase"].(string))
	if err != nil {
		t.Fatalf("decrypt node passphrase: %v", err)
	}
	nodeKR, err := crypto.UnlockNodeKey(createReq["NodeKey"].(string), pass)
	if err != nil {
		t.Fatalf("unlock node key: %v", err)
	}
	// Node key unlocks the hash key; it matches the returned node's.
	hashKey, err := nodeKR.DecryptArmored(createReq["NodeHashKey"].(string))
	if err != nil {
		t.Fatalf("decrypt hash key: %v", err)
	}
	if !bytes.Equal(hashKey, node.hashKey) {
		t.Error("decrypted hash key != node.hashKey")
	}
	// The request Hash is the name lookup hash keyed by the parent's
	// NodeHashKey.
	if want := crypto.NameHash("pics", root.hashKey); createReq["Hash"] != want {
		t.Errorf("Hash = %v, want %v", createReq["Hash"], want)
	}
	// Name decrypts with the parent KR.
	plain, err := w.rootKR.DecryptArmored(createReq["Name"].(string))
	if err != nil {
		t.Fatalf("decrypt name: %v", err)
	}
	if string(plain) != "pics" {
		t.Errorf("name = %q", plain)
	}
	// The returned node is usable: hash key and raw link populated.
	if len(node.hashKey) == 0 {
		t.Error("returned node has no hash key")
	}
	if node.link == nil || node.link.FolderProperties == nil || node.link.NodeKey == "" || node.link.NodePassphrase == "" {
		t.Errorf("returned node link record incomplete: %+v", node.link)
	}
}

// TestCreateFolderRejectsFileParent: parent must be a folder.
func TestCreateFolderRejectsFileParent(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, nil)
	defer srv.Close()
	c := w.newClient(t, srv)
	file := &Node{ShareID: w.shareID, LinkID: "f1", Type: NodeTypeFile}
	if _, err := c.CreateFolder(context.Background(), file, "x"); err == nil {
		t.Fatal("expected error for file parent")
	}
}
