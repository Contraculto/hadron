package drive

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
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

func TestSyncPreservesSearchIndexUntilRefreshOrTruncation(t *testing.T) {
	w := newWorld(t)
	var requests atomic.Int32
	phase := "incremental"
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		countingSearchServer(t, w, &requests)(mux)
		mux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"evLatest"}`))
		})
		mux.HandleFunc("/drive/v2/volumes/vol1/events/", func(rw http.ResponseWriter, r *http.Request) {
			switch phase {
			case "refresh":
				_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"evR","More":0,"Refresh":1}`))
			case "truncated":
				var b strings.Builder
				b.WriteString(`{"Code":1000,"EventID":"evT","More":0,"Refresh":0,"Events":[`)
				for i := 0; i < maxSyncChanges+5; i++ {
					if i > 0 {
						b.WriteByte(',')
					}
					fmt.Fprintf(&b, `{"EventType":2,"EventID":"e%d","Link":{"LinkID":"uniq%d"}}`, i, i)
				}
				b.WriteString(`]}`)
				_, _ = rw.Write([]byte(b.String()))
			default:
				_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"evInc","More":0,"Refresh":0,
					"Events":[{"EventType":2,"EventID":"ev1","Link":{"LinkID":"f1"}}]}`))
			}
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
	if err := cc.SetEntity(c.userID, "shares", "list", []byte(`[]`), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := cc.SetEntity(c.userID, "meta", "keep-meta", []byte("yes"), time.Hour); err != nil {
		t.Fatal(err)
	}
	// First Sync only records the baseline cursor; nothing is purged.
	if changed, err := c.Sync(context.Background(), "vol1"); err != nil || changed {
		t.Fatalf("first Sync = %v, %v", changed, err)
	}

	// Ordinary incremental change: non-meta entities like shares purge, but
	// search-index and meta survive, and Search reuses the cached index.
	if err := cc.SetEventCursor(c.userID, "vol1", "ev0"); err != nil {
		t.Fatal(err)
	}
	res, err := c.SyncChanges(context.Background(), "vol1")
	if err != nil || !res.Changed || res.Refresh || res.Truncated {
		t.Fatalf("incremental SyncChanges = %+v, %v", res, err)
	}
	if _, ok, err := cc.GetEntity(c.userID, searchIndexKind, root.LinkID, time.Now()); err != nil || !ok {
		t.Fatalf("search index purged on incremental change: hit=%v err=%v", ok, err)
	}
	if _, ok, _ := cc.GetEntity(c.userID, "shares", "list", time.Now()); ok {
		t.Fatal("non-meta shares cache should still purge on incremental change")
	}
	if _, ok, _ := cc.GetEntity(c.userID, "meta", "keep-meta", time.Now()); !ok {
		t.Fatal("meta row purged on incremental change")
	}
	before := requests.Load()
	if _, err := c.Search(context.Background(), root, "budget"); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != before {
		t.Fatalf("Search re-walked tree after incremental Sync: requests %d -> %d", before, requests.Load())
	}

	// Refresh invalidates search-index along with non-meta entities, keeps meta.
	phase = "refresh"
	if err := cc.SetEventCursor(c.userID, "vol1", "evInc"); err != nil {
		t.Fatal(err)
	}
	res, err = c.SyncChanges(context.Background(), "vol1")
	if err != nil || !res.Changed || !res.Refresh {
		t.Fatalf("Refresh SyncChanges = %+v, %v", res, err)
	}
	if _, ok, err := cc.GetEntity(c.userID, searchIndexKind, root.LinkID, time.Now()); err != nil || ok {
		t.Fatalf("search index survived Refresh: hit=%v err=%v", ok, err)
	}
	if _, ok, _ := cc.GetEntity(c.userID, "meta", "keep-meta", time.Now()); !ok {
		t.Fatal("meta row purged on Refresh")
	}

	// Rebuild the index, then verify a Truncated incremental event set also purges it.
	phase = ""
	if _, err := c.BuildSearchIndex(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := cc.GetEntity(c.userID, searchIndexKind, root.LinkID, time.Now()); !ok {
		t.Fatal("rebuilt search index not cached")
	}
	phase = "truncated"
	if err := cc.SetEventCursor(c.userID, "vol1", "evR"); err != nil {
		t.Fatal(err)
	}
	res, err = c.SyncChanges(context.Background(), "vol1")
	if err != nil || !res.Changed || !res.Truncated {
		t.Fatalf("Truncated SyncChanges = %+v, %v", res, err)
	}
	if _, ok, err := cc.GetEntity(c.userID, searchIndexKind, root.LinkID, time.Now()); err != nil || ok {
		t.Fatalf("search index survived Truncated event set: hit=%v err=%v", ok, err)
	}
	if _, ok, _ := cc.GetEntity(c.userID, "meta", "keep-meta", time.Now()); !ok {
		t.Fatal("meta row purged on Truncated event set")
	}
}

func TestSyncCursorResetPurgesSearchIndex(t *testing.T) {
	w := newWorld(t)
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"evLatest"}`))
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
	if err := cc.SetEntity(c.userID, searchIndexKind, w.rootID, []byte(`[{"rel":"old"}]`), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := cc.SetEntity(c.userID, "meta", "client_uid", []byte("keep"), time.Hour); err != nil {
		t.Fatal(err)
	}
	// First baseline with no cursor row keeps the fresh index and sets cursor.
	changed, err := c.Sync(context.Background(), "vol1")
	if err != nil || changed {
		t.Fatalf("baseline Sync = %v, %v", changed, err)
	}
	if _, ok, _ := cc.GetEntity(c.userID, searchIndexKind, w.rootID, time.Now()); !ok {
		t.Fatal("first baseline without prior cursor must not purge search index")
	}
	// Explicit reset (stored empty cursor) purges the search index only.
	if err := cc.SetEventCursor(c.userID, "vol1", ""); err != nil {
		t.Fatal(err)
	}
	changed, err = c.Sync(context.Background(), "vol1")
	if err != nil || changed {
		t.Fatalf("reset-cursor Sync = %v, %v", changed, err)
	}
	if _, ok, _ := cc.GetEntity(c.userID, searchIndexKind, w.rootID, time.Now()); ok {
		t.Fatal("search index survived stored empty cursor reset")
	}
	if _, ok, _ := cc.GetEntity(c.userID, "meta", "client_uid", time.Now()); !ok {
		t.Fatal("meta client_uid purged on cursor reset")
	}
	if cur, ok, _ := cc.GetEventCursor(c.userID, "vol1"); !ok || cur != "evLatest" {
		t.Fatalf("cursor = %q, ok=%v", cur, ok)
	}
}
