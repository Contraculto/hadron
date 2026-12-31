//go:build integration

package integration

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/auth"
	"github.com/Contraculto/hadron/backup"
	"github.com/Contraculto/hadron/drive"
)

// TestMultiPairSlice runs two independent pairs — one mirror-up, one two-way —
// against two remote folders, and asserts neither run touches the other's
// files. Requires PROTON_TEST_USER / PROTON_TEST_PASSWORD (and optionally
// PROTON_TEST_MAILBOX_PASSWORD / PROTON_TEST_TOTP, as in TestM0Slice).
func TestMultiPairSlice(t *testing.T) {
	user := os.Getenv("PROTON_TEST_USER")
	pass := os.Getenv("PROTON_TEST_PASSWORD")
	if user == "" || pass == "" {
		t.Skip("PROTON_TEST_USER/PASSWORD not set")
	}
	mailboxPass := os.Getenv("PROTON_TEST_MAILBOX_PASSWORD")
	if mailboxPass == "" {
		mailboxPass = pass
	}
	totp := os.Getenv("PROTON_TEST_TOTP")

	t.Log(auth.Disclosure) // third-party disclosure, per Proton's requirements

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	apiClient := api.New(api.Config{AppVersion: appVersion})
	if _, err := auth.Login(ctx, apiClient, auth.Credentials{
		Username: user,
		Password: pass,
		TOTP: func() (string, error) {
			if totp == "" {
				return "", fmt.Errorf("account requires 2FA; set PROTON_TEST_TOTP")
			}
			return totp, nil
		},
	}); err != nil {
		t.Fatalf("login: %v", err)
	}
	cli, err := drive.New(ctx, apiClient, mailboxPass)
	if err != nil {
		t.Fatalf("drive client: %v", err)
	}
	root, err := cli.Root(ctx)
	if err != nil {
		t.Fatalf("root: %v", err)
	}

	stamp := time.Now().Unix()
	folderA, err := cli.CreateFolder(ctx, root, fmt.Sprintf("subatomic-mp-a-%d", stamp))
	if err != nil {
		t.Fatalf("create folder A: %v", err)
	}
	folderB, err := cli.CreateFolder(ctx, root, fmt.Sprintf("subatomic-mp-b-%d", stamp))
	if err != nil {
		t.Fatalf("create folder B: %v", err)
	}
	t.Cleanup(func() {
		_ = cli.Trash(ctx, folderA)
		_ = cli.Trash(ctx, folderB)
	})

	// Pair A (mirror-up) holds only-a.txt; pair B (two-way) holds only-b.txt.
	oneWay := t.TempDir()
	if err := os.WriteFile(filepath.Join(oneWay, "only-a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	twoWay := t.TempDir()
	if err := os.WriteFile(filepath.Join(twoWay, "only-b.txt"), []byte("b"), 0o644); err != nil {
		t.Fatal(err)
	}

	runEngine := func(mode backup.Mode, local string, remote *drive.Node, index string) backup.Result {
		t.Helper()
		engine, err := backup.New(cli, backup.Options{
			LocalRoot: local,
			Root:      remote,
			StatePath: index,
			Mode:      mode,
		})
		if err != nil {
			t.Fatalf("backup.New: %v", err)
		}
		res, err := engine.Run(ctx)
		if err != nil {
			t.Fatalf("run (%s): %v", mode, err)
		}
		return res
	}

	resA := runEngine(backup.ModeMirrorUp, oneWay, folderA, filepath.Join(t.TempDir(), "a.json"))
	if resA.Uploaded != 1 || len(resA.Failed) > 0 {
		t.Fatalf("pair A run = %+v", resA)
	}
	resB := runEngine(backup.ModeTwoWay, twoWay, folderB, filepath.Join(t.TempDir(), "b.json"))
	if resB.Uploaded != 1 || len(resB.Failed) > 0 {
		t.Fatalf("pair B run = %+v", resB)
	}

	// Each remote folder holds exactly its own file.
	if names := remoteNames(t, ctx, cli, folderA); !equalSet(names, []string{"only-a.txt"}) {
		t.Fatalf("pair A remote = %v", names)
	}
	if names := remoteNames(t, ctx, cli, folderB); !equalSet(names, []string{"only-b.txt"}) {
		t.Fatalf("pair B remote = %v", names)
	}

	// A file appears remotely in B (e.g. from a phone); the two-way pair
	// brings it down, and pair A never sees it.
	if err := uploadSmall(t, ctx, cli, folderB, "from-phone.txt", "ph"); err != nil {
		t.Fatal(err)
	}
	runEngine(backup.ModeMirrorUp, oneWay, folderA, filepath.Join(t.TempDir(), "a.json"))
	resB2 := runEngine(backup.ModeTwoWay, twoWay, folderB, filepath.Join(t.TempDir(), "b.json"))
	if resB2.Downloaded != 1 || len(resB2.Failed) > 0 {
		t.Fatalf("pair B second run = %+v", resB2)
	}
	if _, err := os.Stat(filepath.Join(twoWay, "from-phone.txt")); err != nil {
		t.Fatalf("remote file not downloaded into pair B: %v", err)
	}
	if names := remoteNames(t, ctx, cli, folderA); !equalSet(names, []string{"only-a.txt"}) {
		t.Fatalf("pair A remote changed: %v", names)
	}
	if _, err := os.Stat(filepath.Join(oneWay, "from-phone.txt")); err == nil {
		t.Fatal("pair B's file leaked into pair A's local folder")
	}

	// Both local trees hold exactly their own two files.
	for _, tc := range []struct {
		dir   string
		names []string
	}{
		{oneWay, []string{"only-a.txt"}},
		{twoWay, []string{"only-b.txt", "from-phone.txt"}},
	} {
		ents, err := os.ReadDir(tc.dir)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, e := range ents {
			got = append(got, e.Name())
		}
		if !equalSet(got, tc.names) {
			t.Fatalf("%s local = %v, want %v", tc.dir, got, tc.names)
		}
	}
}

// remoteNames lists the file names in a remote folder.
func remoteNames(t *testing.T, ctx context.Context, cli *drive.Client, folder *drive.Node) []string {
	t.Helper()
	kids, err := cli.List(ctx, folder)
	if err != nil {
		t.Fatalf("list %s: %v", folder.LinkID, err)
	}
	var names []string
	for _, k := range kids {
		if k.Type == drive.NodeTypeFile {
			names = append(names, k.Name)
		}
	}
	return names
}

// uploadSmall uploads a tiny file into a remote folder.
func uploadSmall(t *testing.T, ctx context.Context, cli *drive.Client, folder *drive.Node, name, body string) error {
	t.Helper()
	_, err := cli.Upload(ctx, folder, name, bytes.NewReader([]byte(body)))
	return err
}

// equalSet reports whether two name sets match ignoring order.
func equalSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	counts := map[string]int{}
	for _, n := range a {
		counts[n]++
	}
	for _, n := range b {
		counts[n]--
		if counts[n] < 0 {
			return false
		}
	}
	return true
}
