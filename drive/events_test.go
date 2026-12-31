package drive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/cache"
)

func userHandler(w *world) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "User": map[string]any{
			"ID": "u1", "Name": "rod", "Email": w.addrEmail,
			"Keys": []map[string]any{{"ID": "k1", "PrivateKey": w.addrArmor, "Primary": 1, "Active": 1}},
		}})
	}
}

func seedCryptoCache(t *testing.T, w *world, c *cache.Cache) {
	t.Helper()
	if err := c.SetCrypto("u1", &cache.CachedCrypto{
		User: api.User{
			ID:    "u1",
			Name:  "rod",
			Email: w.addrEmail,
			Keys:  []api.Key{{ID: "k1", PrivateKey: w.addrArmor, Primary: 1, Active: 1}},
		},
		Addresses: []api.Address{{
			ID:     w.addrID,
			Email:  w.addrEmail,
			Order:  0,
			Status: 1,
			Keys:   []api.Key{{ID: "k2", PrivateKey: w.addrArmor, Primary: 1, Active: 1}},
		}},
		Salts: []api.KeySalt{},
	}, time.Hour); err != nil {
		t.Fatal(err)
	}
}

func seedEntityCache(t *testing.T, w *world, c *cache.Cache) {
	t.Helper()

	passMsg, err := w.addrKR.EncryptArmored(w.sharePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	passSig, err := w.addrKR.SignDetached(w.sharePass)
	if err != nil {
		t.Fatal(err)
	}
	rootHashKeyMsg, err := w.rootKR.EncryptArmored(w.rootHashKey, nil)
	if err != nil {
		t.Fatal(err)
	}

	sharesList, _ := json.Marshal([]api.ShareMetadata{{
		ShareID:  w.shareID,
		LinkID:   w.rootID,
		VolumeID: "vol1",
		Type:     1,
		State:    1,
		Flags:    1,
	}})
	share := api.Share{
		ShareMetadata: api.ShareMetadata{
			ShareID:  w.shareID,
			LinkID:   w.rootID,
			VolumeID: "vol1",
			Type:     1,
			State:    1,
			Flags:    1,
		},
		AddressID:           w.addrID,
		AddressKeyID:        "k2",
		Key:                 w.shareArmor,
		Passphrase:          passMsg,
		PassphraseSignature: passSig,
	}
	shareData, _ := json.Marshal(share)
	rootLink := api.Link{
		LinkID: w.rootID,
		Type:   1,
		State:  1,
		FolderProperties: &api.FolderProperties{
			NodeHashKey: rootHashKeyMsg,
		},
	}
	rootLinkData, _ := json.Marshal(rootLink)

	if err := c.SetEntity("u1", "shares", "list", sharesList, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := c.SetEntity("u1", "share", w.shareID, shareData, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := c.SetEntity("u1", "root_link", w.rootID, rootLinkData, time.Hour); err != nil {
		t.Fatal(err)
	}
}

func TestSyncFollowsEventChainAndPurgesCache(t *testing.T) {
	w := newWorld(t)

	dir := t.TempDir()
	c, err := cache.Open(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	// Seed crypto + entity cache so Root() would succeed without API calls.
	seedCryptoCache(t, w, c)
	seedEntityCache(t, w, c)

	// Track which event endpoints were hit.
	var latestCalls int
	var eventCalls []string

	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", userHandler(w))
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) {
		t.Fatal("unexpected address fetch")
	})
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) {
		t.Fatal("unexpected salts fetch")
	})
	mux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
		latestCalls++
		_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "EventID": "evt3"})
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/events/evt1", func(rw http.ResponseWriter, r *http.Request) {
		eventCalls = append(eventCalls, "evt1")
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"Code":    1000,
			"EventID": "evt2",
			"More":    1,
			"Events": []map[string]any{{
				"EventType": 1,
				"EventID":   "evt1-1",
				"Link":      map[string]any{"LinkID": "link1", "ParentLinkID": w.rootID},
			}},
		})
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/events/evt2", func(rw http.ResponseWriter, r *http.Request) {
		eventCalls = append(eventCalls, "evt2")
		_ = json.NewEncoder(rw).Encode(map[string]any{
			"Code":    1000,
			"EventID": "evt3",
			"More":    0,
			"Events": []map[string]any{
				{
					"EventType": 2,
					"EventID":   "evt2-1",
					"Link":      map[string]any{"LinkID": "link1", "ParentLinkID": w.rootID, "IsTrashed": true},
				},
				{
					"EventType": 1,
					"EventID":   "evt2-2",
					"Link":      map[string]any{"LinkID": "link2", "ParentLinkID": w.rootID},
				},
			},
		})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := New(context.Background(), apiNew(srv), w.pass, WithCache(c))
	if err != nil {
		t.Fatal(err)
	}

	// Seed an old cursor.
	if err := c.SetEventCursor("u1", "vol1", "evt1"); err != nil {
		t.Fatal(err)
	}

	res, err := client.SyncChanges(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Changed || res.Refresh || res.EventCount != 3 {
		t.Fatalf("SyncChanges result = %+v, want Changed=true Refresh=false EventCount=3", res)
	}
	if len(res.Changes) != 2 ||
		res.Changes[0].LinkID != "link1" || res.Changes[0].ParentLinkID != w.rootID ||
		res.Changes[0].EventType != 2 || !res.Changes[0].Trashed ||
		res.Changes[1].LinkID != "link2" || res.Changes[1].EventType != 1 || res.Changes[1].Trashed {
		t.Fatalf("SyncChanges changes = %+v", res.Changes)
	}

	if latestCalls != 1 {
		t.Fatalf("latestCalls = %d", latestCalls)
	}
	if len(eventCalls) != 2 || eventCalls[0] != "evt1" || eventCalls[1] != "evt2" {
		t.Fatalf("eventCalls = %v", eventCalls)
	}

	// Cached entities should have been purged.
	_, ok, err := c.GetEntity("u1", "shares", "list", time.Now())
	if err != nil || ok {
		t.Fatalf("expected shares cache purged, ok=%v err=%v", ok, err)
	}

	cursor, ok, err := c.GetEventCursor("u1", "vol1")
	if err != nil || !ok || cursor != "evt3" {
		t.Fatalf("cursor=%q ok=%v err=%v", cursor, ok, err)
	}
}

func TestSyncFirstRunStoresCursor(t *testing.T) {
	w := newWorld(t)

	dir := t.TempDir()
	c, err := cache.Open(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	seedCryptoCache(t, w, c)

	var latestCalls int

	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", userHandler(w))
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) {
		t.Fatal("unexpected address fetch")
	})
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) {
		t.Fatal("unexpected salts fetch")
	})
	mux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
		latestCalls++
		_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "EventID": "evtX"})
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/events/", func(rw http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected event fetch: %s", r.URL.Path)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := New(context.Background(), apiNew(srv), w.pass, WithCache(c))
	if err != nil {
		t.Fatal(err)
	}

	changed, err := client.Sync(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("expected changed = false")
	}

	if latestCalls != 1 {
		t.Fatalf("latestCalls = %d", latestCalls)
	}

	cursor, ok, err := c.GetEventCursor("u1", "vol1")
	if err != nil || !ok || cursor != "evtX" {
		t.Fatalf("cursor=%q ok=%v err=%v", cursor, ok, err)
	}
}

func TestSyncNoOpWhenCursorMatchesLatest(t *testing.T) {
	w := newWorld(t)

	dir := t.TempDir()
	c, err := cache.Open(filepath.Join(dir, "crypto.sqlite"), filepath.Join(dir, "entities.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()

	seedCryptoCache(t, w, c)
	seedEntityCache(t, w, c)

	if err := c.SetEventCursor("u1", "vol1", "evtX"); err != nil {
		t.Fatal(err)
	}

	var latestCalls int

	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", userHandler(w))
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) {
		t.Fatal("unexpected address fetch")
	})
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) {
		t.Fatal("unexpected salts fetch")
	})
	mux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
		latestCalls++
		_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "EventID": "evtX"})
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/events/", func(rw http.ResponseWriter, r *http.Request) {
		t.Fatalf("unexpected event fetch: %s", r.URL.Path)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := New(context.Background(), apiNew(srv), w.pass, WithCache(c))
	if err != nil {
		t.Fatal(err)
	}

	changed, err := client.Sync(context.Background(), "vol1")
	if err != nil {
		t.Fatal(err)
	}
	if changed {
		t.Fatal("expected changed = false")
	}

	if latestCalls != 1 {
		t.Fatalf("latestCalls = %d", latestCalls)
	}

	// Cached entities should remain intact.
	_, ok, err := c.GetEntity("u1", "shares", "list", time.Now())
	if err != nil || !ok {
		t.Fatalf("expected shares cache intact, ok=%v err=%v", ok, err)
	}

	cursor, ok, err := c.GetEventCursor("u1", "vol1")
	if err != nil || !ok || cursor != "evtX" {
		t.Fatalf("cursor=%q ok=%v err=%v", cursor, ok, err)
	}
}

func TestSyncChangesTruncatesLargeChangeSets(t *testing.T) {
	events := make([]map[string]any, maxSyncChanges+1)
	for i := range events {
		events[i] = map[string]any{
			"EventType": 1,
			"EventID":   "e",
			"Link":      map[string]any{"LinkID": "link-" + jsonNumber(i), "ParentLinkID": "parent"},
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"Code": 1000, "EventID": "ev2", "More": 0, "Events": events,
		})
	}))
	defer srv.Close()
	c := &Client{api: api.New(api.Config{BaseURL: srv.URL, AppVersion: "test"})}
	res, next, err := c.pollVolumeEventChain(context.Background(), "vol", "ev1")
	if err != nil {
		t.Fatal(err)
	}
	if next != "ev2" || !res.Changed || !res.Truncated {
		t.Fatalf("result = %+v next=%q", res, next)
	}
	if res.EventCount != maxSyncChanges+1 || len(res.Changes) != maxSyncChanges {
		t.Fatalf("EventCount=%d Changes=%d, want %d / %d", res.EventCount, len(res.Changes), maxSyncChanges+1, maxSyncChanges)
	}
}

func jsonNumber(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}
