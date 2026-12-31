package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestServerTimeOffsetHeadersAndNow(t *testing.T) {
	t.Run("x-pm-date unix seconds preferred over Date", func(t *testing.T) {
		wantServer := time.Now().Add(45 * time.Second).Truncate(time.Second)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("x-pm-date", strconv.FormatInt(wantServer.Unix(), 10))
			w.Header().Set("Date", time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat))
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
		}))
		defer srv.Close()
		c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
		if err := c.Get(context.Background(), "/x", nil); err != nil {
			t.Fatal(err)
		}
		got := c.Now()
		if diff := got.Sub(wantServer); diff < -time.Second || diff > 5*time.Second {
			t.Fatalf("Now() = %v, want within seconds of %v", got, wantServer)
		}
		if off := c.ServerTimeOffset(); off < 30*time.Second || off > 60*time.Second {
			t.Fatalf("ServerTimeOffset = %v, want ~45s", off)
		}
	})

	t.Run("invalid x-pm-date falls back to HTTP-date Date", func(t *testing.T) {
		wantServer := time.Now().Add(-30 * time.Second).UTC().Truncate(time.Second)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("x-pm-date", "not-a-date")
			w.Header().Set("Date", wantServer.Format(http.TimeFormat))
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
		if _, err := c.GetRaw(context.Background(), srv.URL+"/raw", nil); err != nil {
			t.Fatal(err)
		}
		diff := c.Now().Sub(wantServer)
		if diff < -2*time.Second || diff > 5*time.Second {
			t.Fatalf("Now() = %v, want near %v (diff %v)", c.Now(), wantServer, diff)
		}
	})

	t.Run("PostMultipart also updates offset and invalid ignored", func(t *testing.T) {
		var valid atomic.Bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if valid.Load() {
				w.Header().Set("x-pm-date", strconv.FormatInt(time.Now().Add(90*time.Second).Unix(), 10))
			} else {
				w.Header().Set("x-pm-date", "garbage")
				w.Header().Set("Date", "also-garbage")
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
		if err := c.PostMultipart(context.Background(), srv.URL+"/up", nil, "Block", "b", []byte("x")); err != nil {
			t.Fatal(err)
		}
		if c.ServerTimeOffset() != 0 {
			t.Fatalf("invalid headers changed offset: %v", c.ServerTimeOffset())
		}
		valid.Store(true)
		if err := c.PostMultipart(context.Background(), srv.URL+"/up", nil, "Block", "b", []byte("x")); err != nil {
			t.Fatal(err)
		}
		if c.ServerTimeOffset() < 80*time.Second {
			t.Fatalf("PostMultipart did not update server time offset: %v", c.ServerTimeOffset())
		}
	})

	t.Run("concurrent valid and invalid headers race-free", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/bad" {
				w.Header().Set("x-pm-date", "garbage")
			} else {
				w.Header().Set("x-pm-date", fmt.Sprint(time.Now().Add(time.Minute).Unix()))
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
		}))
		defer srv.Close()
		c := New(Config{BaseURL: srv.URL, AppVersion: "test"})
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(2)
			go func(i int) {
				defer wg.Done()
				path := "/good"
				if i%2 == 1 {
					path = "/bad"
				}
				for j := 0; j < 20; j++ {
					_ = c.Get(context.Background(), path, nil)
					_ = c.Now()
					_ = c.ServerTimeOffset()
				}
			}(i)
			go func(i int) {
				defer wg.Done()
				for j := 0; j < 20; j++ {
					_, err := c.GetRaw(context.Background(), srv.URL+fmt.Sprintf("/g%d", i%2), nil)
					_ = err
				}
			}(i)
		}
		wg.Wait()
	})

	if _, ok := parseServerDate(""); ok {
		t.Fatal("empty date parsed")
	}
	if _, ok := parseServerDate("not a date"); ok {
		t.Fatal("junk date parsed")
	}
	if tm, ok := parseServerDate("2026-10-09T06:00:00Z"); !ok || tm.Hour() != 6 {
		t.Fatalf("RFC3339 date failed: %v %v", tm, ok)
	}
}

func TestRequirementsHookParsingAndDelivery(t *testing.T) {
	var calls atomic.Int32
	var last Requirements
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/both":
			w.Header().Set("x-pm-drive-requirements", "drive=1 photos=3 docs=2 DRIVE=4 bad5 drive= x= y=-1 z=NaN pair=a=b unknownscope=8")
			w.Header().Set("x-pm-drive-platform-requirements", "required=2.0.0 suggested=9.9.9 badtoken required= also=ok")
		case "/features-only":
			w.Header().Set("x-pm-drive-requirements", "drive=2")
		case "/none":
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Code": 1000})
	}))
	defer srv.Close()

	c := New(Config{
		BaseURL:    srv.URL,
		AppVersion: "test",
		OnRequirements: func(r Requirements) {
			calls.Add(1)
			last = r
		},
	})
	if err := c.Get(context.Background(), "/none", nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 0 {
		t.Fatal("callback called without headers")
	}

	if err := c.Get(context.Background(), "/both", nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("calls = %d, want 1 for one response with both headers", calls.Load())
	}
	if last.FeatureMasks["drive"] != 4 { // last wins like Map.set in official CLI
		t.Errorf("drive mask = %d, want 4 (later DRIVE key lowercased & overwrote)", last.FeatureMasks["drive"])
	}
	if last.FeatureMasks["photos"] != 3 || last.FeatureMasks["docs"] != 2 || last.FeatureMasks["unknownscope"] != 8 {
		t.Errorf("FeatureMasks = %#v", last.FeatureMasks)
	}
	for _, badKey := range []string{"y", "z", "x", "bad5", ""} {
		if _, ok := last.FeatureMasks[badKey]; ok {
			t.Errorf("invalid mask key %q parsed into %#v", badKey, last.FeatureMasks)
		}
	}
	if last.RequiredVersion != "2.0.0" || last.SuggestedVersion != "9.9.9" {
		t.Errorf("platform versions = %q / %q", last.RequiredVersion, last.SuggestedVersion)
	}
	if !strings.Contains(last.DriveHeader, "drive=1") || !strings.Contains(last.PlatformHeader, "required=2.0.0") {
		t.Errorf("raw headers not preserved: %+v", last)
	}

	if err := c.Get(context.Background(), "/features-only", nil); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || last.FeatureMasks["drive"] != 2 || last.RequiredVersion != "" {
		t.Fatalf("features-only response = %+v, calls=%d", last, calls.Load())
	}
}
