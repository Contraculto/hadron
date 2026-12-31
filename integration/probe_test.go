//go:build integration

// Endpoint probes: these tests discover which Drive endpoints a live server
// still serves. They are opt-in (PROBE=1) and never run in a normal
// integration pass.
package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/auth"
	"github.com/Contraculto/hadron/drive"
)

type prober struct {
	t    *testing.T
	hc   *http.Client
	base string
	uid  string
	tok  string
}

func newProber(t *testing.T) (*prober, *drive.Client, *drive.Node) {
	t.Helper()
	if os.Getenv("PROBE") == "" {
		t.Skip("set PROBE=1 to run endpoint probes")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)

	user, pass := os.Getenv("PROTON_TEST_USER"), os.Getenv("PROTON_TEST_PASSWORD")
	apiClient := api.New(api.Config{AppVersion: appVersion})
	sess, err := auth.Login(ctx, apiClient, auth.Credentials{Username: user, Password: pass})
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	cli, err := drive.New(ctx, apiClient, pass)
	if err != nil {
		t.Fatalf("drive: %v", err)
	}
	root, err := cli.Root(ctx)
	if err != nil {
		t.Fatalf("root: %v", err)
	}
	return &prober{t: t, hc: &http.Client{Timeout: 30 * time.Second}, base: api.DefaultBaseURL,
		uid: sess.UID, tok: sess.AccessToken}, cli, root
}

func (p *prober) raw(ctx context.Context, method, path string, body any) (int, string) {
	p.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			p.t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, rdr)
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("x-pm-appversion", appVersion)
	req.Header.Set("x-pm-uid", p.uid)
	req.Header.Set("Authorization", "Bearer "+p.tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	s := strings.ReplaceAll(string(b), "\n", " ")
	if len(s) > 260 {
		s = s[:260] + "…"
	}
	return resp.StatusCode, s
}

// full is like raw but returns the complete body (no truncation).
func (p *prober) full(ctx context.Context, method, path string, body any) (int, string) {
	p.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			p.t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, rdr)
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("x-pm-appversion", appVersion)
	req.Header.Set("x-pm-uid", p.uid)
	req.Header.Set("Authorization", "Bearer "+p.tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// withAppVersion runs one raw request with a specific x-pm-appversion.
func (p *prober) withAppVersion(ctx context.Context, version, method, path string, body any) (int, string) {
	p.t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, bytes.NewReader(b))
	if err != nil {
		p.t.Fatal(err)
	}
	req.Header.Set("x-pm-appversion", version)
	req.Header.Set("x-pm-uid", p.uid)
	req.Header.Set("Authorization", "Bearer "+p.tok)
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.hc.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	s := strings.ReplaceAll(string(out), "\n", " ")
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return resp.StatusCode, s
}

func (p *prober) probe(ctx context.Context, method, path string, body any) {
	code, out := p.raw(ctx, method, path, body)
	p.t.Logf("%-6s %s -> %d %s", method, path, code, out)
}

// TestProbeVolumeUsage records which volume route still serves the quota
// numbers: the official clients' /drive/volumes/{id} and the retired
// /drive/v2/volumes/{id} that Usage used to call.
func TestProbeVolumeUsage(t *testing.T) {
	p, _, root := newProber(t)
	ctx := context.Background()

	vol := root.VolumeID
	p.probe(ctx, "GET", "/drive/volumes/"+vol, nil)
	p.probe(ctx, "GET", "/drive/v2/volumes/"+vol, nil)
}

func TestProbeTrashAndRename(t *testing.T) {
	p, cli, root := newProber(t)
	ctx := context.Background()

	name := fmt.Sprintf("subatomic-probe-%d.txt", time.Now().Unix())
	f, err := cli.Upload(ctx, root, name, strings.NewReader("probe"))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	vol, share, link := root.VolumeID, root.ShareID, f.LinkID
	t.Logf("volume=%s share=%s link=%s", vol, share, link)

	t.Log("== trash listing")
	p.probe(ctx, "GET", "/drive/v2/volumes/"+vol+"/trash?Page=0&PageSize=5", nil)
	p.probe(ctx, "GET", "/drive/volumes/"+vol+"/trash?Page=0&PageSize=5", nil)

	t.Log("== rename")
	p.probe(ctx, "PUT", "/drive/v2/volumes/"+vol+"/links/"+link+"/rename", map[string]any{"Name": "x"})

	t.Log("== move")
	p.probe(ctx, "PUT", "/drive/v2/volumes/"+vol+"/links/"+link+"/move", map[string]any{"ParentLinkID": root.LinkID})
	p.probe(ctx, "PUT", "/drive/v2/volumes/"+vol+"/files/"+link+"/move", map[string]any{"ParentLinkID": root.LinkID})

	t.Log("== revisions")
	p.probe(ctx, "GET", "/drive/shares/"+share+"/files/"+link+"/revisions", nil)

	// Trash, then restore candidates.
	if err := cli.Trash(ctx, f); err != nil {
		t.Fatalf("trash: %v", err)
	}
	t.Log("== trash listing after trash")
	code, trashRaw := p.raw(ctx, "GET", "/drive/v2/volumes/"+vol+"/trash?Page=0&PageSize=5", nil)
	t.Logf("v2 trash -> %d %s", code, trashRaw)
	p.probe(ctx, "GET", "/drive/v2/volumes/"+vol+"/trash/"+link, nil)
	p.probe(ctx, "GET", "/drive/shares/"+share+"/links/"+link, nil)
	t.Log("== restore")
	p.probe(ctx, "POST", "/drive/v2/volumes/"+vol+"/trash/restore_multiple", map[string]any{"LinkIDs": []string{link}})
	p.probe(ctx, "PUT", "/drive/v2/volumes/"+vol+"/trash/restore_multiple", map[string]any{"LinkIDs": []string{link}})
	p.probe(ctx, "POST", "/drive/v2/volumes/"+vol+"/trash/restore", map[string]any{"LinkIDs": []string{link}})
	p.probe(ctx, "PUT", "/drive/shares/"+share+"/trash/restore_multiple", map[string]any{"LinkIDs": []string{link}})
	// Deliberately NOT probing DELETE /drive/volumes/{vol}/trash: it empties the
	// account's entire trash, which is destructive for the user running it.
}
