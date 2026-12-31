package drive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Contraculto/hadron/crypto"
)

// resolveServer serves a two-level tree — root has docs/, docs has notes.txt —
// with the link, revision, and block routes Resolve and Download need.
func resolveServer(t *testing.T, w *world, notesText []byte) *httptest.Server {
	t.Helper()
	docsLink, docsKR := makeFolderLink(t, w, "docs1", "docs")
	docsLink["SignatureEmail"] = w.addrEmail
	notesLink, notesHash, notesEnc := makeFileLink(t, w, "docs1", docsKR, "notes1", "notes.txt", "revnotes", notesText)
	notesLink["SignatureEmail"] = w.addrEmail
	notesLink["FileProperties"].(map[string]any)["ActiveRevision"].(map[string]any)["CreateTime"] = 1700000000
	notesSig := notesLink["_encSig"].(string)
	delete(notesLink, "_encSig")

	byID := map[string]map[string]any{"docs1": docsLink, "notes1": notesLink}
	manifestSig := manifestSigForHashes(t, w, notesHash)
	var srv *httptest.Server
	srv = coreWorldServer(t, w, func(extra *http.ServeMux) {
		extra.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write(coreChildrenJSON(t, []string{"docs1"}, nil, false))
		})
		extra.HandleFunc("/drive/v2/volumes/vol1/folders/docs1/children", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write(coreChildrenJSON(t, []string{"notes1"}, nil, false))
		})
		extra.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, byID, true))
		extra.HandleFunc("/drive/v2/volumes/vol1/files/notes1/revisions/revnotes", func(rw http.ResponseWriter, r *http.Request) {
			allBlocks := []map[string]any{{
				"Index": 1, "BareURL": srv.URL + "/blocks/notes1/1",
				"Token": "tok-notes1", "Hash": notesHash, "EncSignature": notesSig,
			}}
			xferWriteJSON(rw, map[string]any{"Code": 1000, "Revision": map[string]any{
				"ID": "revnotes", "State": 1, "Size": notesLink["Size"], "ManifestSignature": manifestSig,
				"SignatureEmail": w.addrEmail, "Blocks": coreBlocksPage(r, allBlocks, revisionBlockPageSize),
			}})
		})
		extra.HandleFunc("/blocks/notes1/1", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write(notesEnc)
		})
	})
	return srv
}

// Search returns lightweight nodes: using one must fail with a typed error,
// never a panic, and Resolve must turn it into a fully working node.
func TestSearchResultsAreResolvable(t *testing.T) {
	w := newWorld(t)
	notesText := []byte("hello notes\n")
	srv := resolveServer(t, w, notesText)
	defer srv.Close()

	c := w.newClient(t, srv)
	ctx := context.Background()
	root, err := c.Root(ctx)
	if err != nil {
		t.Fatal(err)
	}

	folders, err := c.Search(ctx, root, "docs")
	if err != nil || len(folders) != 1 {
		t.Fatalf("Search folders = %v, %v", folders, err)
	}
	files, err := c.Search(ctx, root, "notes")
	if err != nil || len(files) != 1 {
		t.Fatalf("Search files = %v, %v", files, err)
	}

	// Unresolved nodes fail with a typed error instead of panicking.
	if _, err := c.List(ctx, folders[0]); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("List err = %v, want ErrUnresolvedNode", err)
	}
	if _, err := c.Download(ctx, files[0]); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("Download err = %v, want ErrUnresolvedNode", err)
	}
	if _, err := c.TrashList(ctx, folders[0]); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("TrashList err = %v, want ErrUnresolvedNode", err)
	}
	if _, err := c.TrashList(ctx, nil); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("TrashList(nil) err = %v, want ErrUnresolvedNode", err)
	}
	if _, err := c.List(ctx, nil); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("List(nil) err = %v, want ErrUnresolvedNode", err)
	}

	// Resolve the folder, then list it.
	docs, err := c.Resolve(ctx, root, folders[0])
	if err != nil {
		t.Fatalf("Resolve folder: %v", err)
	}
	kids, err := c.List(ctx, docs)
	if err != nil {
		t.Fatalf("List resolved folder: %v", err)
	}
	if len(kids) != 1 || kids[0].Name != "notes.txt" {
		t.Fatalf("kids = %+v", kids)
	}

	// Resolve the file through its parent chain, then download it.
	notes, err := c.Resolve(ctx, root, files[0])
	if err != nil {
		t.Fatalf("Resolve file: %v", err)
	}
	if notes.RevisionID != "revnotes" {
		t.Fatalf("resolved node = %+v, want the link record's revision", notes)
	}
	rc, err := c.Download(ctx, notes)
	if err != nil {
		t.Fatalf("Download resolved file: %v", err)
	}
	body, err := io.ReadAll(rc)
	if closeErr := rc.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != string(notesText) {
		t.Fatalf("content = %q", body)
	}

	// Resolving a resolved node returns it unchanged; root resolves to itself.
	if again, err := c.Resolve(ctx, root, notes); err != nil || again != notes {
		t.Fatalf("Resolve resolved = %v, %v", again, err)
	}
	if r2, err := c.Resolve(ctx, root, root); err != nil || r2 != root {
		t.Fatalf("Resolve root = %v, %v", r2, err)
	}
}

// linkServer serves the given link records by ID, for Resolve chain tests.
// Any link ID not in the map 404s.
func linkServer(t *testing.T, w *world, links map[string]map[string]any) *httptest.Server {
	t.Helper()
	return coreWorldServer(t, w, func(extra *http.ServeMux) {
		extra.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, links, true))
	})
}

// chainLinks builds depth folder links f1..fN (f1 hangs off the world root,
// each fi off f(i-1)) plus one file link under fN. All levels share one node
// key; the unlock walk does not care.
func chainLinks(t *testing.T, w *world, depth int) (links map[string]map[string]any, leafID string) {
	t.Helper()
	pass := crypto.RandomPassphrase(32)
	_, armor, err := crypto.GenerateNodeKey("chain", pass)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := crypto.UnlockNodeKey(armor, pass)
	if err != nil {
		t.Fatal(err)
	}
	links = map[string]map[string]any{}
	parentID, parentKR := w.rootID, w.rootKR
	for i := 1; i <= depth; i++ {
		id := fmt.Sprintf("f%d", i)
		passMsg, err := parentKR.EncryptArmored(pass, nil)
		if err != nil {
			t.Fatal(err)
		}
		links[id] = map[string]any{
			"LinkID": id, "ParentLinkID": parentID, "Type": NodeTypeFolder, "State": 1,
			"Name": "x", "NodeKey": armor, "NodePassphrase": passMsg,
		}
		parentID, parentKR = id, kr
	}
	passMsg, err := parentKR.EncryptArmored(pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	links["leaf"] = map[string]any{
		"LinkID": "leaf", "ParentLinkID": parentID, "Type": NodeTypeFile, "State": 1,
		"Name": "x", "NodeKey": armor, "NodePassphrase": passMsg,
	}
	return links, "leaf"
}

// A node whose parent chain reaches the volume root without passing through
// the given root is not resolvable against it.
func TestResolveRejectsChainThatNeverReachesRoot(t *testing.T) {
	w := newWorld(t)
	srv := linkServer(t, w, map[string]map[string]any{
		"orphan1": {"LinkID": "orphan1", "ParentLinkID": "", "Type": NodeTypeFile, "State": 1, "Name": "x"},
	})
	defer srv.Close()
	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Resolve(context.Background(), root, &Node{ShareID: w.shareID, LinkID: "orphan1", Type: NodeTypeFile})
	if !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("err = %v, want ErrUnresolvedNode", err)
	}
	if !strings.Contains(err.Error(), "not under root") {
		t.Fatalf("err = %v, want the not-under-root reason", err)
	}
}

// A parent chain past the depth cap is refused rather than walked forever.
func TestResolveRejectsTooDeepChain(t *testing.T) {
	w := newWorld(t)
	links, leafID := chainLinks(t, w, 34)
	srv := linkServer(t, w, links)
	defer srv.Close()
	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Resolve(context.Background(), root, &Node{ShareID: w.shareID, LinkID: leafID, Type: NodeTypeFile})
	if !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("err = %v, want ErrUnresolvedNode", err)
	}
	if !strings.Contains(err.Error(), "deeper than 32") {
		t.Fatalf("err = %v, want the depth reason", err)
	}
}

// A parent that 404s mid-chain (purged) surfaces the fetch error, not a
// resolution refusal.
func TestResolveFailsWhenParentIsPurged(t *testing.T) {
	w := newWorld(t)
	srv := linkServer(t, w, map[string]map[string]any{
		"child1": {"LinkID": "child1", "ParentLinkID": "purged1", "Type": NodeTypeFile, "State": 1, "Name": "x"},
	})
	defer srv.Close()
	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Resolve(context.Background(), root, &Node{ShareID: w.shareID, LinkID: "child1", Type: NodeTypeFile})
	if err == nil {
		t.Fatal("want an error for a purged parent")
	}
	if errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("err = %v, want a fetch error, not ErrUnresolvedNode", err)
	}
	if !strings.Contains(err.Error(), "purged1") {
		t.Fatalf("err = %v, want the parent ID", err)
	}
}

// A node with no link ID fails cleanly instead of hitting the API with an
// empty ID.
func TestResolveRejectsNodeWithoutLinkID(t *testing.T) {
	w := newWorld(t)
	srv := coreWorldServer(t, w, nil)
	defer srv.Close()
	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Resolve(context.Background(), root, &Node{Type: NodeTypeFile}); !errors.Is(err, ErrUnresolvedNode) {
		t.Fatalf("err = %v, want ErrUnresolvedNode", err)
	}
}
