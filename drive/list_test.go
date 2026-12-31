package drive

import (
	"context"
	"net/http"
	"testing"

	"github.com/Contraculto/hadron/crypto"
)

// childLink builds one Link record under the world's root (parent = root KR).
func childLink(t *testing.T, w *world, id, name string, typ int) map[string]any {
	t.Helper()
	nameMsg, err := w.rootKR.EncryptArmored([]byte(name), nil)
	if err != nil {
		t.Fatal(err)
	}
	nodePass := crypto.RandomPassphrase(32)
	nodeKR, nodeArmor, err := crypto.GenerateNodeKey("node", nodePass)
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
	var folderProps any
	var fileProps any
	if typ == NodeTypeFolder {
		hashKey := crypto.RandomPassphrase(32)
		hashKeyMsg, err := nodeKR.EncryptArmored(hashKey, nil)
		if err != nil {
			t.Fatal(err)
		}
		folderProps = map[string]any{"NodeHashKey": hashKeyMsg}
	} else {
		fileProps = map[string]any{
			"ActiveRevision": map[string]any{
				"ID": id + "-rev", "Size": 0, "CreateTime": 1700000000, "State": 1,
			},
		}
	}
	return map[string]any{
		"LinkID": id, "ParentLinkID": w.rootID, "Type": typ, "State": 1,
		"Name": nameMsg, "Size": 0, "MIMEType": "",
		"NodeKey": nodeArmor, "NodePassphrase": passMsg, "NodePassphraseSignature": passSig,
		"SignatureEmail": w.addrEmail, "NameSignatureEmail": w.addrEmail,
		"FolderProperties": folderProps, "FileProperties": fileProps,
	}
}

func TestListChildren(t *testing.T) {
	w := newWorld(t)
	links := []map[string]any{
		childLink(t, w, "f1", "hello.txt", NodeTypeFile),
		childLink(t, w, "d1", "Documents", NodeTypeFolder),
	}
	byID := map[string]map[string]any{}
	var ids []string
	for _, l := range links {
		id := l["LinkID"].(string)
		byID[id] = l
		ids = append(ids, id)
	}
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children",
			func(rw http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("AnchorID") != "" {
					t.Errorf("first page carried AnchorID = %q", r.URL.Query().Get("AnchorID"))
				}
				_, _ = rw.Write(coreChildrenJSON(t, ids, nil, false))
			})
		mux.HandleFunc("/drive/v2/volumes/vol1/links", coreLinksPostHandler(t, byID, true))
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
	if len(nodes) != 2 {
		t.Fatalf("len(nodes) = %d, want 2", len(nodes))
	}
	if nodes[0].LinkID != "f1" || nodes[1].LinkID != "d1" {
		t.Fatalf("order = [%s %s], want [f1 d1]", nodes[0].LinkID, nodes[1].LinkID)
	}
	if nodes[0].kr != nil {
		t.Fatal("file key should stay locked after List")
	}
	if nodes[1].kr == nil || len(nodes[1].hashKey) == 0 {
		t.Fatal("folder key/hash key not unlocked")
	}
}

func TestListNodeKeepsServerSize(t *testing.T) {
	w := newWorld(t)
	link := childLink(t, w, "f1", "size.txt", NodeTypeFile)
	link["Size"] = 4096
	link["MIMEType"] = "text/plain"
	link["FileProperties"] = map[string]any{
		"ActiveRevision": map[string]any{"ID": "r1", "Size": 4096, "State": 1, "CreateTime": 1700000123},
	}
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children",
			func(rw http.ResponseWriter, r *http.Request) {
				_, _ = rw.Write(coreChildrenJSON(t, []string{"f1"}, nil, 0))
			})
		mux.HandleFunc("/drive/v2/volumes/vol1/links", coreLinksPostHandler(t, map[string]map[string]any{"f1": link}, true))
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
	if len(nodes) != 1 {
		t.Fatalf("len(nodes) = %d", len(nodes))
	}
	// Size is the server's (encrypted) byte count; the engine indexes it as
	// such, so it must be passed through unchanged.
	if nodes[0].Size != 4096 || nodes[0].MIMEType != "text/plain" || nodes[0].RevisionID != "r1" || nodes[0].RevisionTime != 1700000123 {
		t.Fatalf("node = %+v", nodes[0])
	}
}

func TestListEmptyFolder(t *testing.T) {
	w := newWorld(t)
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children",
			func(rw http.ResponseWriter, r *http.Request) {
				_, _ = rw.Write(coreChildrenJSON(t, []string{}, nil, false))
			})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, _ := c.Root(context.Background())
	nodes, err := c.List(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 0 {
		t.Fatalf("len(nodes) = %d, want 0", len(nodes))
	}
}
