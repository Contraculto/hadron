package drive

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRestoreRevisionWaitsForNewActiveRevision(t *testing.T) {
	orig := restorePollInterval
	restorePollInterval = 5 * time.Millisecond
	t.Cleanup(func() { restorePollInterval = orig })

	w := newWorld(t)
	var restored atomic.Bool
	var postFetches atomic.Int32
	var badBody atomic.Bool
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/files/f1/revisions/revB/restore", func(rw http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			if strings.TrimSpace(string(b)) != "{}" {
				badBody.Store(true)
			}
			restored.Store(true)
			rw.WriteHeader(http.StatusAccepted)
			_, _ = rw.Write([]byte(`{"Code":1002}`))
		})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			active := "revA"
			if restored.Load() {
				// Proton creates a brand-new active revision ID rather than reusing revB's ID.
				if postFetches.Add(1) >= 2 {
					active = "revC-new-active"
				}
			}
			lm := map[string]any{
				"LinkID": "f1", "Type": 2, "State": 1,
				"FileProperties": map[string]any{"ActiveRevision": map[string]any{"RevisionID": active, "EncryptedSize": 123, "CreateTime": 777}},
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Links": []any{coreLinkEnvelope(lm)}})
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	c.restoreTimeout = 2 * time.Second
	f := &Node{ShareID: w.shareID, VolumeID: "vol1", LinkID: "f1", Type: NodeTypeFile, RevisionID: "revA"}
	start := time.Now()
	if err := c.RestoreRevision(context.Background(), f, "revB"); err != nil {
		t.Fatalf("RestoreRevision: %v", err)
	}
	if badBody.Load() {
		t.Fatal("restore POST body was not {}")
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("RestoreRevision took %v, expected fast poll completion", elapsed)
	}
	if f.RevisionID != "revC-new-active" {
		t.Fatalf("f.RevisionID = %s, want new active revC-new-active", f.RevisionID)
	}
	if f.link == nil || f.link.FileProperties.ActiveRevision.ID != "revC-new-active" || f.link.FileProperties.ActiveRevision.CreateTime != 777 {
		t.Fatalf("f.link not updated to new active revision: %+v", f.link)
	}
	if got := postFetches.Load(); got < 2 {
		t.Fatalf("expected polling after restore before active switch, got %d post-restore fetches", got)
	}
}

func TestRestoreRevisionPollTimeout(t *testing.T) {
	orig := restorePollInterval
	restorePollInterval = 2 * time.Millisecond
	t.Cleanup(func() { restorePollInterval = orig })

	w := newWorld(t)
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/files/f1/revisions/revB/restore", func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusAccepted)
			_, _ = rw.Write([]byte(`{"Code":1002}`))
		})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			lm := map[string]any{
				"LinkID": "f1", "Type": 2, "State": 1,
				"FileProperties": map[string]any{"ActiveRevision": map[string]any{"RevisionID": "revA", "EncryptedSize": 10}},
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Links": []any{coreLinkEnvelope(lm)}})
		})
	})
	defer srv.Close()

	o := &clientOptions{}
	WithRestoreTimeout(40 * time.Millisecond)(o)
	c := w.newClient(t, srv)
	c.restoreTimeout = o.restoreTimeout
	f := &Node{ShareID: w.shareID, VolumeID: "vol1", LinkID: "f1", Type: NodeTypeFile, RevisionID: "revA"}
	start := time.Now()
	err := c.RestoreRevision(context.Background(), f, "revB")
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("timeout restore took too long: %v", time.Since(start))
	}
}

func TestRestoreRevisionCallerCancelInterruptsPoll(t *testing.T) {
	orig := restorePollInterval
	restorePollInterval = time.Second
	t.Cleanup(func() { restorePollInterval = orig })

	w := newWorld(t)
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/v2/volumes/vol1/files/f1/revisions/revB/restore", func(rw http.ResponseWriter, r *http.Request) {
			rw.WriteHeader(http.StatusAccepted)
			_, _ = rw.Write([]byte(`{"Code":1002}`))
		})
		mux.HandleFunc("POST /drive/v2/volumes/vol1/links", func(rw http.ResponseWriter, r *http.Request) {
			lm := map[string]any{
				"LinkID": "f1", "Type": 2, "State": 1,
				"FileProperties": map[string]any{"ActiveRevision": map[string]any{"RevisionID": "revA"}},
			}
			_ = json.NewEncoder(rw).Encode(map[string]any{"Code": 1000, "Links": []any{coreLinkEnvelope(lm)}})
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	f := &Node{ShareID: w.shareID, VolumeID: "vol1", LinkID: "f1", Type: NodeTypeFile, RevisionID: "revA"}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := c.RestoreRevision(ctx, f, "revB")
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want caller DeadlineExceeded", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("caller cancel did not interrupt 1s poll interval promptly: %v", time.Since(start))
	}
}
