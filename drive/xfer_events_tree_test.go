package drive

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
)

func TestSyncCachelessBaselinePollingFastForwardAndVolumeLost(t *testing.T) {
	w := newWorld(t)
	var latestEventID atomic.Value
	latestEventID.Store("ev0")

	mux := http.NewServeMux()
	addAcctHandlers(t, w, mux)
	mux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
		xferWriteJSON(rw, map[string]any{"Code": 1000, "EventID": latestEventID.Load()})
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/events/", func(rw http.ResponseWriter, r *http.Request) {
		id := r.URL.Path[len("/drive/v2/volumes/vol1/events/"):]
		switch id {
		case "ev0":
			xferWriteJSON(rw, map[string]any{
				"Code": 1000, "EventID": "ev1", "More": false,
				"Events": []map[string]any{{"EventType": 2, "EventID": "e1", "Link": map[string]any{"LinkID": "f1"}}},
			})
		case "ev1":
			// Fast-forward: empty Events with advanced EventID even though More=1.
			xferWriteJSON(rw, map[string]any{"Code": 1000, "EventID": "ev2", "More": 1, "Events": []any{}})
		case "ev2":
			xferWriteJSON(rw, map[string]any{"Code": 1000, "EventID": "ev3", "More": 0, "Events": []any{}})
		case "lost":
			rw.WriteHeader(http.StatusNotFound)
			xferWriteJSON(rw, map[string]any{"Code": 2501, "Error": "volume not found"})
		default:
			t.Errorf("unexpected event poll cursor %q", id)
			xferWriteJSON(rw, map[string]any{"Code": 1000, "EventID": id, "More": 0, "Events": []any{}})
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := xferNewClient(t, w, srv)
	ctx := context.Background()

	changed, err := c.Sync(ctx, "vol1")
	if err != nil || changed {
		t.Fatalf("first cacheless Sync = (%v, %v), want (false, nil)", changed, err)
	}
	latestEventID.Store("ev1")
	changed, err = c.Sync(ctx, "vol1")
	if err != nil || !changed {
		t.Fatalf("second cacheless Sync = (%v, %v), want (true, nil)", changed, err)
	}
	// Fast-forward from ev1 -> ev2 breaks immediately (does not follow More=1 to ev2 poll?).
	// Next call must resume from stored ev2 cursor.
	changed, err = c.Sync(ctx, "vol1")
	if err != nil || changed {
		t.Fatalf("third cacheless Sync (fast-forward ev1->ev2, changed from events?) = (%v, %v)", changed, err)
	}
	// Fourth call resumes from ev2 -> polls ev2 endpoint (handled above -> advances to ev3).
	changed, err = c.Sync(ctx, "vol1")
	if err != nil || changed {
		t.Fatalf("fourth cacheless Sync = (%v, %v)", changed, err)
	}

	// Volume lost on events/latest (fresh volumeID) and on paged events -> ErrVolumeLost.
	mux2 := http.NewServeMux()
	addAcctHandlers(t, w, mux2)
	mux2.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusNotFound)
		_, _ = rw.Write([]byte(`{"Code":2501,"Error":"not found"}`))
	})
	srv2 := httptest.NewServer(mux2)
	defer srv2.Close()
	c2 := xferNewClient(t, w, srv2)
	_, err = c2.Sync(ctx, "vol1")
	if !errors.Is(err, ErrVolumeLost) {
		t.Fatalf("events/latest 2501 err = %v, want ErrVolumeLost", err)
	}
	var apiErr *api.Error
	if !errors.As(err, &apiErr) || apiErr.Code != 2501 || !api.Is(err, api.ErrNotFound) {
		t.Fatalf("ErrVolumeLost must also wrap underlying *api.Error 2501: %v", err)
	}

	// Paged events HTTP 404 also maps to ErrVolumeLost and leaves cursor intact.
	mux3 := http.NewServeMux()
	addAcctHandlers(t, w, mux3)
	mux3.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
		xferWriteJSON(rw, map[string]any{"Code": 1000, "EventID": "ev0"})
	})
	mux3.HandleFunc("/drive/v2/volumes/vol1/events/ev0", func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusNotFound)
		_, _ = rw.Write([]byte(`{"Error":"gone"}`))
	})
	srv3 := httptest.NewServer(mux3)
	defer srv3.Close()
	c3 := xferNewClient(t, w, srv3)
	if _, err := c3.Sync(ctx, "vol1"); err != nil {
		t.Fatal(err)
	}
	_, err = c3.Sync(ctx, "vol1")
	if !errors.Is(err, ErrVolumeLost) {
		t.Fatalf("paged HTTP 404 err = %v, want ErrVolumeLost", err)
	}
	c3.eventMemMu.Lock()
	cur := c3.eventMemCursors["vol1"]
	c3.eventMemMu.Unlock()
	if cur != "ev0" {
		t.Fatalf("cursor advanced on failed volume-lost poll: %q", cur)
	}
}

func TestSyncCachedPreservesClientUIDAndRefreshAndFastForwardRules(t *testing.T) {
	w := newWorld(t)
	cc := openEventCache(t, w)
	seedCryptoCache(t, w, cc)

	var phase atomic.Int32
	phase.Store(1)
	var evPageCalls atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", userHandler(w))
	mux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
		// Always differ from stored cursor so chain polling runs.
		xferWriteJSON(rw, map[string]any{"Code": 1000, "EventID": "latest-ahead"})
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/events/", func(rw http.ResponseWriter, r *http.Request) {
		evPageCalls.Add(1)
		id := r.URL.Path[len("/drive/v2/volumes/vol1/events/"):]
		switch phase.Load() {
		case 1:
			if id == "ev0" {
				// Refresh with More=1 must break immediately without fetching evNext.
				xferWriteJSON(rw, map[string]any{"Code": 1000, "EventID": "evR", "More": 1, "Refresh": 1, "Events": []any{}})
				return
			}
			t.Errorf("Refresh must not continue paging to %s", id)
		case 2:
			if id == "evR" {
				xferWriteJSON(rw, map[string]any{
					"Code": 1000, "EventID": "evR2", "More": 0,
					"Events": []map[string]any{{"EventType": 2, "EventID": "e", "Link": map[string]any{"LinkID": "l"}}},
				})
				return
			}
		case 3:
			if id == "evR2" {
				// Fast-forward with empty Events and advanced EventID returns accumulated changed=false.
				xferWriteJSON(rw, map[string]any{"Code": 1000, "EventID": "evFast", "More": 0, "Events": []any{}})
				return
			}
		}
		xferWriteJSON(rw, map[string]any{"Code": 1000, "EventID": id, "More": 0, "Events": []any{}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := New(context.Background(), apiNew(srv), w.pass, WithCache(cc))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	uidBefore := client.getClientUID()
	if uidBefore == "" {
		t.Fatal("expected client_uid initialized")
	}
	if _, ok, err := cc.GetEntity(client.userID, "meta", "client_uid", time.Now()); err != nil || !ok {
		t.Fatalf("client_uid meta row missing at start: ok=%v err=%v", ok, err)
	}

	// Phase 1: Refresh invalidates non-meta entities and preserves meta client_uid.
	if err := cc.SetEntity(client.userID, "shares", "list", []byte(`[]`), time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := cc.SetEventCursor(client.userID, "vol1", "ev0"); err != nil {
		t.Fatal(err)
	}
	beforePages := evPageCalls.Load()
	changed, err := client.Sync(ctx, "vol1")
	if err != nil || !changed {
		t.Fatalf("Refresh Sync = %v, %v", changed, err)
	}
	if evPageCalls.Load() != beforePages+1 {
		t.Fatalf("Refresh did not stop paging immediately: page calls delta = %d", evPageCalls.Load()-beforePages)
	}
	if got := client.getClientUID(); got != uidBefore {
		t.Fatalf("client_uid changed across Sync refresh: %q -> %q", uidBefore, got)
	}
	if _, ok, err := cc.GetEntity(client.userID, "meta", "client_uid", time.Now()); err != nil || !ok {
		t.Fatalf("meta client_uid row wiped by Sync purge: ok=%v err=%v", ok, err)
	}
	if _, ok, err := cc.GetEntity(client.userID, "shares", "list", time.Now()); err != nil || ok {
		t.Fatalf("non-meta shares entity not purged on refresh: ok=%v err=%v", ok, err)
	}
	if got, _, _ := cc.GetEventCursor(client.userID, "vol1"); got != "evR" {
		t.Fatalf("cursor after Refresh = %q, want evR", got)
	}

	// Phase 2: ordinary events invalidate non-meta, preserve meta, advance cursor once at end.
	phase.Store(2)
	if err := cc.SetEntity(client.userID, "nodes", "f1", []byte(`{}`), time.Hour); err != nil {
		t.Fatal(err)
	}
	changed, err = client.Sync(ctx, "vol1")
	if err != nil || !changed {
		t.Fatalf("event Sync = %v, %v", changed, err)
	}
	if _, ok, _ := cc.GetEntity(client.userID, "nodes", "f1", time.Now()); ok {
		t.Fatal("non-meta entity survived event invalidation")
	}
	if _, ok, _ := cc.GetEntity(client.userID, "meta", "client_uid", time.Now()); !ok {
		t.Fatal("client_uid wiped on ordinary event invalidation")
	}

	// Phase 3: fast-forward updates cursor and returns changed=false (no invalidation needed).
	phase.Store(3)
	if err := cc.SetEntity(client.userID, "nodes", "keep", []byte(`{}`), time.Hour); err != nil {
		t.Fatal(err)
	}
	changed, err = client.Sync(ctx, "vol1")
	if err != nil || changed {
		t.Fatalf("fast-forward Sync = %v, %v, want (false, nil)", changed, err)
	}
	if got, _, _ := cc.GetEventCursor(client.userID, "vol1"); got != "evFast" {
		t.Fatalf("fast-forward cursor = %q, want evFast", got)
	}
	if _, ok, _ := cc.GetEntity(client.userID, "nodes", "keep", time.Now()); !ok {
		t.Fatal("fast-forward must not purge entity cache")
	}

	// Cached client losing access to volume events returns ErrVolumeLost.
	lostMux := http.NewServeMux()
	lostMux.HandleFunc("/core/v4/users", userHandler(w))
	lostMux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusNotFound)
		_, _ = rw.Write([]byte(`{"Code":2501,"Error":"gone"}`))
	})
	lostSrv := httptest.NewServer(lostMux)
	defer lostSrv.Close()
	lostClient, err := New(context.Background(), apiNew(lostSrv), w.pass, WithCache(cc))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lostClient.Sync(ctx, "vol1"); !errors.Is(err, ErrVolumeLost) {
		t.Fatalf("cached Sync on 2501 events/latest err = %v, want ErrVolumeLost", err)
	}
}

func TestUnsafeNodeNameCrossPlatformTable(t *testing.T) {
	unsafe := []string{
		"", ".", "..", "a/b", `a\b`, "a:b", "C:evil", "con.txt", "CON", "aux", "PRN.log", "NUL",
		"com1", "COM9.txt", "lpt1", "LPT9.foo", "trailing.", "trailing ", "a\x00b", "a\x01b", "a\x1fb", "a\x7fb", "\x00",
	}
	for _, name := range unsafe {
		if !unsafeNodeName(name) {
			t.Errorf("unsafeNodeName(%q) = false, want true", name)
		}
	}
	safe := []string{"normal.txt", "foo.bar", "résumé.pdf", ".hidden", ".config.json", "con2.txt", "com10.txt", "nul2"}
	for _, name := range safe {
		if unsafeNodeName(name) {
			t.Errorf("unsafeNodeName(%q) = true, want false", name)
		}
	}
}

func TestDownloadTreeRejectsPreExistingIntermediateSymlink(t *testing.T) {
	w := newWorld(t)
	srv, _ := treeServer(t, w, []byte("top content"), []byte("nested content"), "")
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	parent := t.TempDir()
	dst := filepath.Join(parent, "dst")
	outside := t.TempDir()
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pre-plant localRoot/sub as a symlink to an outside directory.
	if err := os.Symlink(outside, filepath.Join(dst, "sub")); err != nil {
		t.Fatal(err)
	}

	res, err := c.DownloadTree(context.Background(), root, dst, DownloadTreeOptions{Overwrite: true})
	if err != nil {
		t.Fatalf("DownloadTree returned tree-level error instead of per-file failure: %v", err)
	}
	foundFailed := false
	for i, rel := range res.Failed {
		if rel == "sub/data.bin" {
			foundFailed = true
			if res.FailedAt(i) == nil {
				t.Fatal("FailedAt missing error for symlink-blocked file")
			}
		}
	}
	if !foundFailed {
		t.Fatalf("res.Failed = %v, want sub/data.bin in failed entries", res.Failed)
	}
	outsideEntries, err := os.ReadDir(outside)
	if err != nil {
		t.Fatal(err)
	}
	if len(outsideEntries) != 0 {
		t.Fatalf("files were written through pre-existing symlink into outside dir: %v", outsideEntries)
	}
	if got, err := os.ReadFile(filepath.Join(dst, "top.txt")); err != nil || string(got) != "top content" {
		t.Fatalf("unrelated top.txt should still download: %q err=%v", got, err)
	}
}
