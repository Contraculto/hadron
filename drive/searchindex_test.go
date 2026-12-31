package drive

import (
	"context"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Contraculto/hadron/cache"
)

// countingSearchServer serves a flat tree and counts children requests, so the
// tests can prove a cached index avoids re-listing.
func countingSearchServer(t *testing.T, w *world, counter *atomic.Int32) func(*http.ServeMux) {
	t.Helper()
	byID := map[string]map[string]any{
		"f1": childLink(t, w, "f1", "Holiday.jpg", NodeTypeFile),
		"f2": childLink(t, w, "f2", "budget.txt", NodeTypeFile),
		"d1": childLink(t, w, "d1", "Photos", NodeTypeFolder),
	}
	return func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children",
			func(rw http.ResponseWriter, r *http.Request) {
				counter.Add(1)
				_, _ = rw.Write(coreChildrenJSON(t, []string{"f1", "f2", "d1"}, nil, false))
			})
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/d1/children",
			func(rw http.ResponseWriter, r *http.Request) {
				counter.Add(1)
				_, _ = rw.Write(coreChildrenJSON(t, []string{}, nil, false))
			})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, byID, true))
	}
}

func TestSearchIndexIsCachedAndReused(t *testing.T) {
	w := newWorld(t)
	var requests atomic.Int32
	srv := coreWorldServer(t, w, countingSearchServer(t, w, &requests))
	defer srv.Close()

	dir := t.TempDir()
	cc, err := cache.Open(filepath.Join(dir, "c.sqlite"), filepath.Join(dir, "e.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()

	c, err := New(context.Background(), apiNew(srv), w.pass, WithCache(cc))
	if err != nil {
		t.Fatal(err)
	}
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	first, err := c.Search(context.Background(), root, "holiday")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(first) != 1 || first[0].Name != "Holiday.jpg" || first[0].LinkID != "f1" {
		t.Fatalf("matches = %+v", first)
	}
	afterFirst := requests.Load()
	if afterFirst == 0 {
		t.Fatal("search did not list the tree")
	}

	// A second query is served from the cached index: no more listings.
	if _, err := c.Search(context.Background(), root, "budget"); err != nil {
		t.Fatalf("second Search: %v", err)
	}
	if got := requests.Load(); got != afterFirst {
		t.Fatalf("second search listed again: %d -> %d requests", afterFirst, got)
	}

	// An explicit rebuild refreshes the index from the server.
	if _, err := c.BuildSearchIndex(context.Background(), root); err != nil {
		t.Fatalf("BuildSearchIndex: %v", err)
	}
	if got := requests.Load(); got <= afterFirst {
		t.Fatalf("rebuild did not list: %d", got)
	}
}

func TestSearchIndexWithoutCacheStillWorks(t *testing.T) {
	w := newWorld(t)
	var requests atomic.Int32
	srv := coreWorldServer(t, w, countingSearchServer(t, w, &requests))
	defer srv.Close()

	c := w.newClient(t, srv) // no cache
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(context.Background(), root, "budget"); err != nil {
		t.Fatalf("Search: %v", err)
	}
	before := requests.Load()
	if _, err := c.Search(context.Background(), root, "budget"); err != nil {
		t.Fatalf("Search: %v", err)
	}
	if requests.Load() <= before {
		t.Fatal("cacheless search should re-list the tree")
	}
}

func TestSyncPurgesTheSearchIndex(t *testing.T) {
	w := newWorld(t)
	var requests atomic.Int32
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		countingSearchServer(t, w, &requests)(mux)
		mux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"ev1"}`))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/events/ev0",
			func(rw http.ResponseWriter, r *http.Request) {
				_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"ev1","More":0,"Refresh":0,
					"Events":[{"EventType":2,"EventID":"ev1","Link":{"LinkID":"f1"}}]}`))
			})
	})
	defer srv.Close()

	dir := t.TempDir()
	cc, err := cache.Open(filepath.Join(dir, "c.sqlite"), filepath.Join(dir, "e.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cc.Close() }()

	c, err := New(context.Background(), apiNew(srv), w.pass, WithCache(cc))
	if err != nil {
		t.Fatal(err)
	}
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Search(context.Background(), root, "holiday"); err != nil {
		t.Fatal(err)
	}
	// First Sync only records the cursor; nothing is purged.
	if changed, err := c.Sync(context.Background(), "vol1"); err != nil || changed {
		t.Fatalf("first Sync = %v, %v", changed, err)
	}
	// Pretend the cursor is old and the server has an event: the index must go.
	if err := cc.SetEventCursor(c.userID, "vol1", "ev0"); err != nil {
		t.Fatal(err)
	}
	changed, err := c.Sync(context.Background(), "vol1")
	if err != nil || !changed {
		t.Fatalf("Sync = %v, %v", changed, err)
	}
	if _, ok, err := cc.GetEntity(c.userID, "search-index", root.LinkID, time.Now()); err != nil || ok {
		t.Fatalf("search index survived a change: hit=%v err=%v", ok, err)
	}
}
