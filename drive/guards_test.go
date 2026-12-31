package drive

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Contraculto/hadron/cache"
)

func TestListStopsWhenPageRepeats(t *testing.T) {
	w := newWorld(t)
	ids := make([]string, 150)
	for i := range ids {
		ids[i] = fmt.Sprintf("f-%03d", i)
	}
	var calls atomic.Int32
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", func(rw http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			anchor := "page-2"
			_ = json.NewEncoder(rw).Encode(map[string]any{
				"Code": 1000, "LinkIDs": ids, "AnchorID": anchor, "More": true,
			})
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		err error
	}
	ch := make(chan result, 1)
	go func() {
		_, err := c.List(context.Background(), root)
		ch <- result{err}
	}()
	select {
	case res := <-ch:
		if res.err == nil || !strings.Contains(res.err.Error(), "non-advancing pagination anchor") {
			t.Fatalf("List err = %v, want non-advancing pagination anchor error", res.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("List hung on a server repeating the same pagination anchor")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("children requests = %d, want 2", got)
	}
}

func openEventCache(t *testing.T, w *world) *cache.Cache {
	t.Helper()
	cc, err := cache.Open(filepath.Join(t.TempDir(), "c.sqlite"), filepath.Join(t.TempDir(), "e.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cc.Close() })
	return cc
}

func TestSyncStoresFinalChainCursorNotLatest(t *testing.T) {
	w := newWorld(t)
	cc := openEventCache(t, w)
	seedCryptoCache(t, w, cc)

	mux := http.NewServeMux()
	mux.HandleFunc("/core/v4/users", userHandler(w))
	mux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"evLatest999"}`))
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/events/ev0", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"ev1","More":1,"Events":[{"EventType":2,"EventID":"a","Link":{"LinkID":"f1"}}]}`))
	})
	mux.HandleFunc("/drive/v2/volumes/vol1/events/ev1", func(rw http.ResponseWriter, r *http.Request) {
		_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"ev2","More":0,"Events":[{"EventType":2,"EventID":"b","Link":{"LinkID":"f2"}}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	client, err := New(context.Background(), apiNew(srv), w.pass, WithCache(cc))
	if err != nil {
		t.Fatal(err)
	}
	if err := cc.SetEventCursor(client.userID, "vol1", "ev0"); err != nil {
		t.Fatal(err)
	}
	changed, err := client.Sync(context.Background(), "vol1")
	if err != nil || !changed {
		t.Fatalf("Sync = %v, %v", changed, err)
	}
	got, ok, err := cc.GetEventCursor(client.userID, "vol1")
	if err != nil || !ok || got != "ev2" {
		t.Fatalf("stored cursor = %q (ok=%v, err=%v), want ev2", got, ok, err)
	}
}

func TestSyncRejectsStuckOrNonTerminatingChains(t *testing.T) {
	for _, tc := range []struct {
		name       string
		handler    func(rw http.ResponseWriter, r *http.Request)
		maxRequest int32
	}{
		{
			name: "same EventID with More=1",
			handler: func(rw http.ResponseWriter, r *http.Request) {
				_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"ev0","More":1}`))
			},
			maxRequest: 1,
		},
		{
			name: "empty EventID with More=1",
			handler: func(rw http.ResponseWriter, r *http.Request) {
				_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"","More":1}`))
			},
			maxRequest: 1,
		},
		{
			name: "More=1 forever capped at maxEventPages",
			handler: func(rw http.ResponseWriter, r *http.Request) {
				id := strings.TrimPrefix(r.URL.Path, "/drive/v2/volumes/vol1/events/")
				next := id + "x"
				_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"` + next + `","More":1,"Events":[{"EventType":2,"EventID":"e","Link":{"LinkID":"f1"}}]}`))
			},
			maxRequest: maxEventPages,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			cc := openEventCache(t, w)
			seedCryptoCache(t, w, cc)

			var eventCalls atomic.Int32
			mux := http.NewServeMux()
			mux.HandleFunc("/core/v4/users", userHandler(w))
			mux.HandleFunc("/drive/volumes/vol1/events/latest", func(rw http.ResponseWriter, r *http.Request) {
				_, _ = rw.Write([]byte(`{"Code":1000,"EventID":"latest-other"}`))
			})
			mux.HandleFunc("/drive/v2/volumes/vol1/events/", func(rw http.ResponseWriter, r *http.Request) {
				eventCalls.Add(1)
				tc.handler(rw, r)
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			client, err := New(context.Background(), apiNew(srv), w.pass, WithCache(cc))
			if err != nil {
				t.Fatal(err)
			}
			if err := cc.SetEventCursor(client.userID, "vol1", "ev0"); err != nil {
				t.Fatal(err)
			}
			_, err = client.Sync(context.Background(), "vol1")
			if err == nil {
				t.Fatal("expected Sync error for stuck/non-terminating event chain")
			}
			if got := eventCalls.Load(); got > tc.maxRequest {
				t.Fatalf("event calls = %d, want at most %d", got, tc.maxRequest)
			}
			if got, _, _ := cc.GetEventCursor(client.userID, "vol1"); got != "ev0" {
				t.Fatalf("failed Sync advanced cursor to %q", got)
			}
		})
	}
}

func TestTruncatedSearchIndexNotPersisted(t *testing.T) {
	w := newWorld(t)
	// Self-similar child whose NodeKey and NodePassphrase are the root's, so
	// every level unlocks the same keyring and names always decrypt.
	nameMsg, err := w.rootKR.EncryptArmored([]byte("child"), nil)
	if err != nil {
		t.Fatal(err)
	}
	passMsg, err := w.rootKR.EncryptArmored(w.rootPass, nil)
	if err != nil {
		t.Fatal(err)
	}
	hashKeyMsg, err := w.rootKR.EncryptArmored(w.rootHashKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	loopLink := map[string]any{
		"LinkID": "loopfolder", "ParentLinkID": w.rootID, "Type": NodeTypeFolder, "State": 1,
		"Name": nameMsg, "NodeKey": w.rootArmor, "NodePassphrase": passMsg,
		"FolderProperties": map[string]any{"NodeHashKey": hashKeyMsg},
	}
	srv := w.newServer(t, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/folders/", func(rw http.ResponseWriter, r *http.Request) {
			if !strings.HasSuffix(r.URL.Path, "/children") {
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = rw.Write(coreChildrenJSON(t, []string{"loopfolder"}, nil, false))
		})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, map[string]map[string]any{
			"loopfolder": loopLink,
		}, true))
	})
	defer srv.Close()

	cc := openEventCache(t, w)
	c, err := New(context.Background(), apiNew(srv), w.pass, WithCache(cc))
	if err != nil {
		t.Fatal(err)
	}
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	index, err := c.BuildSearchIndex(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if len(index) == 0 {
		t.Fatal("expected partial entries from truncated walk")
	}
	if _, ok, err := cc.GetEntity(c.userID, searchIndexKind, root.LinkID, time.Now()); err != nil || ok {
		t.Fatalf("BuildSearchIndex cached truncated index: ok=%v err=%v", ok, err)
	}

	if _, err := c.searchIndex(context.Background(), root); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := cc.GetEntity(c.userID, searchIndexKind, root.LinkID, time.Now()); err != nil || ok {
		t.Fatalf("searchIndex cached truncated index: ok=%v err=%v", ok, err)
	}
}
