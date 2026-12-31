package drive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
)

// xferWriteJSON writes a JSON response with status 200.
func xferWriteJSON(rw http.ResponseWriter, v any) {
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(v)
}

// xferAPIClient builds an api.Client pointing at srv with tiny retry backoff so
// tests exercising 5xx/transport retries finish fast.
func xferAPIClient(srv *httptest.Server) *api.Client {
	c := api.New(api.Config{
		BaseURL:        srv.URL,
		AppVersion:     "test",
		HTTPClient:     srv.Client(),
		Backoff:        time.Millisecond,
		RequestTimeout: 5 * time.Second,
		StorageTimeout: 5 * time.Second,
	})
	c.SetAuth("uid", "tok")
	return c
}

// xferBaseServer builds a fresh mux with base account/share/root endpoints
// (skipping keys in skipBase: "users", "addresses", "salts", "shares") and
// optional extra handlers, independent of testharness_test.go routes.
func xferBaseServer(t *testing.T, w *world, skipBase map[string]bool, extra func(mux *http.ServeMux)) *httptest.Server {
	t.Helper()
	list, detail := w.sharePayloads(t)
	mux := http.NewServeMux()
	if !skipBase["users"] {
		mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	}
	if !skipBase["addresses"] {
		mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	}
	if !skipBase["salts"] {
		mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
	}
	if !skipBase["shares"] {
		mux.HandleFunc("/drive/shares", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(list) })
		mux.HandleFunc("/drive/shares/"+w.shareID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(detail) })
		mux.HandleFunc("/drive/shares/"+w.shareID+"/links/"+w.rootID, func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.rootLinkPayload(t)) })
	}
	if extra != nil {
		extra(mux)
	}
	return httptest.NewServer(mux)
}

func xferNewServer(t *testing.T, w *world, extra func(mux *http.ServeMux)) *httptest.Server {
	t.Helper()
	return xferBaseServer(t, w, nil, extra)
}

func xferNewClient(t *testing.T, w *world, srv *httptest.Server, opts ...ClientOption) *Client {
	t.Helper()
	c, err := New(context.Background(), xferAPIClient(srv), w.pass, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func addAcctHandlers(t *testing.T, w *world, mux *http.ServeMux) {
	t.Helper()
	mux.HandleFunc("/core/v4/users", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.userPayload()) })
	mux.HandleFunc("/core/v4/addresses", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.addressesPayload()) })
	mux.HandleFunc("/core/v4/keys/salts", func(rw http.ResponseWriter, r *http.Request) { _, _ = rw.Write(w.saltsPayload()) })
}
