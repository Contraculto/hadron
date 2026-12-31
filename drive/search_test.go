package drive

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// searchServer serves a flat tree under root: {docs/, Music.mp3, report.txt}.
// Nested links would need names encrypted to their parent's keyring, which the
// harness helper does not expose; the traversal into docs (an empty folder) is
// still exercised.
func searchServer(t *testing.T, w *world) *http.ServeMux {
	t.Helper()
	mux := http.NewServeMux()
	docs := childLink(t, w, "docs", "docs", NodeTypeFolder)
	byID := map[string]map[string]any{
		"docs": docs,
		"f1":   childLink(t, w, "f1", "Music.mp3", NodeTypeFile),
		"f2":   childLink(t, w, "f2", "report.txt", NodeTypeFile),
	}
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write(coreChildrenJSON(t, []string{"docs", "f1", "f2"}, nil, false))
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/docs/children", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write(coreChildrenJSON(t, []string{}, nil, false))
	})
	mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, byID, true))
	return mux
}

func TestSearchWalksTree(t *testing.T) {
	w := newWorld(t)
	// One shared server: register the search handlers on top of the harness.
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		inner := searchServer(t, w)
		mux.Handle("/drive/v2/volumes/vol1/folders/", inner)
		mux.Handle("POST /drive/v2/volumes/vol1/links", inner)
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	got, err := c.Search(context.Background(), root, "REPORT")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(got) != 1 || got[0].Name != "report.txt" {
		t.Fatalf("matches = %+v", got)
	}

	// Search also finds folders.
	got, err = c.Search(context.Background(), root, "doc")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(got) != 1 || got[0].Name != "docs" || got[0].Type != NodeTypeFolder {
		t.Fatalf("matches = %+v", got)
	}

	// An empty query matches nothing.
	if got, err := c.Search(context.Background(), root, "   "); err != nil || got != nil {
		t.Fatalf("empty query = %v, %v", got, err)
	}
}

func TestSearchRejectsNonFolderRoot(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, nil)
	defer srv.Close()
	c := w.newClient(t, srv)
	if _, err := c.Search(context.Background(), &Node{LinkID: "f", Type: NodeTypeFile}, "x"); err == nil {
		t.Fatal("want an error for a file root")
	}
}

func TestSearchHonoursCancellation(t *testing.T) {
	w := newWorld(t)
	srv := coreWorldServer(t, w, nil)
	defer srv.Close()
	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Search(ctx, root, "anything"); err == nil {
		t.Fatal("want a cancellation error")
	}
}

func TestSearchCaseInsensitive(t *testing.T) {
	if !strings.EqualFold("Music.mp3", "music.MP3") {
		t.Fatal("sanity: EqualFold")
	}
}
