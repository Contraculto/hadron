package drive

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/Contraculto/hadron/api"
)

func TestUsageDecodesVolume(t *testing.T) {
	w := newWorld(t)
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/volumes/vol1", func(rw http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet {
				rw.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			_, _ = rw.Write([]byte(`{"Code":1000,"Volume":{"VolumeID":"vol1","UsedSpace":1258291,"MaxSpace":10485760,"State":1}}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, err := c.Usage(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if !u.Known() {
		t.Fatalf("usage = %+v, want known", u)
	}
	// The fixture user record carries no MaxSpace, so volume MaxSpace is the fallback.
	if u.Used != 1258291 || u.Max != 10485760 {
		t.Fatalf("usage = %+v", u)
	}
	if u.Free() != 10485760-1258291 {
		t.Fatalf("free = %d", u.Free())
	}
}

func TestUsagePrefersAccountQuotaMaxSpace(t *testing.T) {
	w := newWorld(t)
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/volumes/vol1", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"Volume":{"VolumeID":"vol1","UsedSpace":500,"MaxSpace":10485760,"Share":{"ShareID":"share-from-volume","LinkID":"rootlink1"}}}`))
		})
	})
	defer srv.Close()
	baseHandler := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/core/v4/users" && r.Method == http.MethodGet {
			_, _ = rw.Write([]byte(`{"Code":1000,"User":{"ID":"u1","Name":"rod","Email":"rod@test.local","MaxSpace":2147483648,"Keys":[{"ID":"k1","PrivateKey":` + strconv.Quote(w.addrArmor) + `,"Primary":1,"Active":1}]}}`))
			return
		}
		baseHandler.ServeHTTP(rw, r)
	})

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, err := c.Usage(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if u.Used != 500 || u.Max != 2147483648 || u.Free() != 2147483648-500 {
		t.Fatalf("usage = %+v, want account MaxSpace quota", u)
	}

	// Volume.Share.ShareID is nested under Volume.Share in the v2/volume record.
	var volResp struct {
		Volume api.Volume `json:"Volume"`
	}
	if err := json.Unmarshal([]byte(`{"Volume":{"VolumeID":"vol1","Share":{"ShareID":"share-from-volume","LinkID":"rootlink1"}}}`), &volResp); err != nil {
		t.Fatal(err)
	}
	if volResp.Volume.Share.ShareID != "share-from-volume" || volResp.Volume.Share.LinkID != "rootlink1" {
		t.Fatalf("Volume.Share = %+v", volResp.Volume.Share)
	}
}

func TestUsageUnknownWhenServerOmitsLimits(t *testing.T) {
	w := newWorld(t)
	srv := coreWorldServer(t, w, func(mux *http.ServeMux) {
		mux.HandleFunc("/drive/volumes/vol1", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write([]byte(`{"Code":1000,"Volume":{"VolumeID":"vol1"}}`))
		})
	})
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	u, err := c.Usage(context.Background(), root)
	if err != nil {
		t.Fatal(err)
	}
	if u.Known() || u.Free() != 0 {
		t.Fatalf("usage = %+v, want unknown", u)
	}
}

func TestUsageRequiresVolumeID(t *testing.T) {
	w := newWorld(t)
	srv := w.newServer(t, nil)
	defer srv.Close()

	c := w.newClient(t, srv)
	if _, err := c.Usage(context.Background(), &Node{LinkID: "x"}); err == nil {
		t.Fatal("expected an error for a node without a volume id")
	}
}
