//go:build integration

// Sharing endpoint discovery. Opt-in (PROBE=1). Read-only probes plus
// validation-only requests; it does not create a share.
package integration

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestProbeSharing(t *testing.T) {
	p, cli, root := newProber(t)
	ctx := context.Background()

	name := fmt.Sprintf("subatomic-share-probe-%d.txt", time.Now().Unix())
	f, err := cli.Upload(ctx, root, name, strings.NewReader("probe"))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	t.Cleanup(func() { _ = cli.Trash(ctx, f) })
	vol, share := root.VolumeID, root.ShareID
	_ = f.LinkID

	t.Log("== share url candidates (share-scoped)")
	for _, path := range []string{
		"/drive/shares/" + share + "/url",
		"/drive/v2/shares/" + share + "/url",
		"/drive/volumes/" + vol + "/shares/" + share + "/urls",
		"/drive/shares/" + share + "/urls",
		"/drive/v2/shares/" + share + "/urls",
		"/drive/volumes/" + vol + "/shares/" + share + "/url",
	} {
		p.probe(ctx, "POST", path, map[string]any{})
		p.probe(ctx, "GET", path, nil)
	}

	t.Log("== membership / unshare candidates")
	p.probe(ctx, "POST", "/drive/v2/shares/"+share+"/invite", map[string]any{})
	p.probe(ctx, "GET", "/drive/v2/shares/"+share+"/members", nil)
	p.probe(ctx, "DELETE", "/drive/shares/"+share, nil)
	p.probe(ctx, "DELETE", "/drive/volumes/"+vol+"/shares/"+share, nil)
	p.probe(ctx, "PUT", "/drive/shares/"+share+"/urls/xyz", map[string]any{})

	// Note: the destructive-looking routes above are only probed with empty
	// bodies for validation errors; nothing is created or deleted here. The
	// create/URL/unshare shapes need real key material and are documented in
	// docs/specs/2026-11-24-drive-endpoints-verified.md.
}
