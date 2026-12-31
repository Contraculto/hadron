#!/usr/bin/env bash
# Full gate for hadron: builds a Go smoke program against this module in
# mktemp -d and runs a real end-to-end sync plus encrypted cache round trip on
# a throwaway fixture, temp index and temp SQLite databases. HOME and XDG
# directories are redirected into the temp dir; nothing reads the real home
# directory, touches systemd, or contacts Proton.
# Full fixture gate. No credentials or Proton network access required.
# 0 = ran and passed · 1 = failed · 2 = could not run.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

step() { printf 'step: %s\n' "$*"; }
ok() { printf 'ok   %s\n' "$*"; }
fail() { printf 'FAIL %s\n' "$*" >&2; }

tmp=""
passed=0
failed=0
emitted=0

emit_report() { # emit_report <exit-code>
    local code="$1"
    if [[ "$emitted" -eq 1 ]]; then
        return
    fi
    emitted=1
    printf 'checks: %d passed, %d failed\n' "$passed" "$failed"
    case "$code" in
        0) printf 'gate: ok\n' ;;
        2) printf 'gate: unverified\n' ;;
        *) printf 'gate: failed\n' ;;
    esac
}

# shellcheck disable=SC2329  # invoked by the EXIT trap
cleanup() {
    local rc=$?
    if [[ -n "$tmp" && -d "$tmp" ]]; then
        rm -rf -- "$tmp"
    fi
    if [[ "$emitted" -eq 0 ]]; then
        if [[ "$rc" -eq 0 ]]; then
            rc=1
        fi
        emit_report "$rc"
    fi
    exit "$rc"
}
trap cleanup EXIT

finish() { # finish <exit-code>
    local code="$1"
    if [[ "$failed" -gt 0 && "$code" -eq 0 ]]; then
        code=1
    fi
    emit_report "$code"
    exit "$code"
}

unverified() {
    printf '%s\n' "$*" >&2
    finish 2
}

record() { # record <description> <status>
    local description="$1" status="$2"
    if [[ "$status" -eq 0 ]]; then
        ok "$description"
        passed=$((passed + 1))
    else
        fail "$description"
        failed=$((failed + 1))
    fi
}

step "check go"
if ! command -v go >/dev/null 2>&1; then
    unverified "go: not installed on this workstation (install Go 1.26+ and re-run)"
fi
if [[ ! -f "$ROOT/go.sum" ]]; then
    unverified "go.sum: missing at $ROOT/go.sum (restore the module checksums before running the gate)"
fi
ok "go and module checksums present"

step "create throwaway temp fixture (mktemp -d)"
tmp="$(mktemp -d)" || unverified "mktemp -d: could not create a temp directory"
mkdir -p "$tmp/fixture/docs" "$tmp/home" "$tmp/config" "$tmp/cache" "$tmp/smoke" ||
    unverified "fixture: could not create the temp directory tree"
printf 'hello hadron full gate\n' > "$tmp/fixture/hello.txt"
printf 'nested\n' > "$tmp/fixture/docs/nested.txt"
state="$tmp/index.json"
cp "$ROOT/go.sum" "$tmp/smoke/go.sum"

{
    sed 's|^module .*|module protonbackupfullsmoke|' "$ROOT/go.mod"
    cat <<EOF

require github.com/Contraculto/hadron v0.0.0

replace github.com/Contraculto/hadron => $ROOT
EOF
} > "$tmp/smoke/go.mod"

cat > "$tmp/smoke/main.go" <<'GOEOF'
package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Contraculto/hadron/backup"
	"github.com/Contraculto/hadron/cache"
	"github.com/Contraculto/hadron/drive"
)

type fakeRemote struct {
	mu        sync.Mutex
	seq       int
	revSeq    int
	byID      map[string]*drive.Node
	children  map[string][]*drive.Node
	content   map[string][]byte
	created   []string
	uploads   []string
	revisions []string
	trashed   []string
}

func newFakeRemote(root *drive.Node) *fakeRemote {
	return &fakeRemote{
		byID:     map[string]*drive.Node{root.LinkID: root},
		children: map[string][]*drive.Node{root.LinkID: nil},
		content:  map[string][]byte{},
	}
}

func (f *fakeRemote) List(_ context.Context, parent *drive.Node) ([]*drive.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	kids := make([]*drive.Node, 0, len(f.children[parent.LinkID]))
	for _, k := range f.children[parent.LinkID] {
		cp := *k
		kids = append(kids, &cp)
	}
	sort.Slice(kids, func(i, j int) bool { return kids[i].Name < kids[j].Name })
	return kids, nil
}

func (f *fakeRemote) newNodeLocked(parent *drive.Node, name string, typ int) *drive.Node {
	f.seq++
	n := &drive.Node{
		ShareID:      parent.ShareID,
		VolumeID:     parent.VolumeID,
		LinkID:       fmt.Sprintf("n%d", f.seq),
		ParentLinkID: parent.LinkID,
		Name:         name,
		Type:         typ,
	}
	f.byID[n.LinkID] = n
	f.children[parent.LinkID] = append(f.children[parent.LinkID], n)
	f.children[n.LinkID] = nil
	return n
}

func (f *fakeRemote) CreateFolder(_ context.Context, parent *drive.Node, name string) (*drive.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.newNodeLocked(parent, name, drive.NodeTypeFolder)
	f.created = append(f.created, name)
	return n, nil
}

func (f *fakeRemote) Upload(_ context.Context, parent *drive.Node, name string, r io.Reader, _ ...drive.TransferOption) (*drive.Node, error) {
	body, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.newNodeLocked(parent, name, drive.NodeTypeFile)
	n.Size = int64(len(body))
	f.revSeq++
	n.RevisionID = fmt.Sprintf("rev%d", f.revSeq)
	f.content[n.LinkID] = body
	f.uploads = append(f.uploads, name)
	return n, nil
}

func (f *fakeRemote) UploadRevision(_ context.Context, existing *drive.Node, r io.Reader, _ ...drive.TransferOption) (*drive.Node, error) {
	body, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	existing.Size = int64(len(body))
	f.revSeq++
	existing.RevisionID = fmt.Sprintf("rev%d", f.revSeq)
	f.content[existing.LinkID] = body
	f.revisions = append(f.revisions, existing.Name)
	return existing, nil
}

func (f *fakeRemote) Download(_ context.Context, n *drive.Node, _ ...drive.TransferOption) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, ok := f.content[n.LinkID]
	if !ok {
		return nil, fmt.Errorf("no content for %s", n.LinkID)
	}
	return io.NopCloser(bytes.NewReader(body)), nil
}

func (f *fakeRemote) Trash(_ context.Context, n *drive.Node) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for pid, kids := range f.children {
		for i, k := range kids {
			if k.LinkID == n.LinkID {
				f.children[pid] = append(kids[:i:i], kids[i+1:]...)
				delete(f.byID, n.LinkID)
				f.trashed = append(f.trashed, n.Name)
				return nil
			}
		}
	}
	return fmt.Errorf("trash: node %s not found", n.LinkID)
}

func (f *fakeRemote) remotePaths(root *drive.Node) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	var walk func(parent *drive.Node, prefix string)
	walk = func(parent *drive.Node, prefix string) {
		for _, k := range f.children[parent.LinkID] {
			rel := k.Name
			if prefix != "" {
				rel = prefix + "/" + k.Name
			}
			out = append(out, rel)
			walk(k, rel)
		}
	}
	walk(root, "")
	sort.Strings(out)
	return out
}

func (f *fakeRemote) nodeAtLocked(root *drive.Node, rel string) (*drive.Node, bool) {
	parent := root
	for _, part := range strings.Split(rel, "/") {
		var found *drive.Node
		for _, k := range f.children[parent.LinkID] {
			if k.Name == part {
				found = k
				break
			}
		}
		if found == nil {
			return nil, false
		}
		parent = found
	}
	return parent, true
}

func (f *fakeRemote) contentAt(root *drive.Node, rel string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.nodeAtLocked(root, rel)
	if !ok {
		return nil, false
	}
	body, ok := f.content[n.LinkID]
	return append([]byte(nil), body...), ok
}

func (f *fakeRemote) uploadCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.uploads)
}

func (f *fakeRemote) createdCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.created)
}

func (f *fakeRemote) revisionCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.revisions)
}

var failedChecks int

func check(desc string, ok bool) {
	if ok {
		fmt.Printf("PASS %s\n", desc)
		return
	}
	fmt.Printf("FAIL %s\n", desc)
	failedChecks++
}

func fatal(format string, args ...any) {
	fmt.Printf("FAIL %s\n", fmt.Sprintf(format, args...))
	os.Exit(1)
}

func main() {
	if len(os.Args) != 4 {
		fatal("usage: full-smoke <fixture> <state> <cache-dir>")
	}
	fixture, state, cacheDir := os.Args[1], os.Args[2], os.Args[3]
	ctx := context.Background()

	root := &drive.Node{
		ShareID:  "s1",
		VolumeID: "v1",
		LinkID:   "root",
		Name:     "root",
		Type:     drive.NodeTypeFolder,
	}
	fr := newFakeRemote(root)

	hello, helloErr := os.ReadFile(filepath.Join(fixture, "hello.txt"))
	nested, nestedErr := os.ReadFile(filepath.Join(fixture, "docs", "nested.txt"))
	if helloErr != nil || nestedErr != nil {
		fatal("read fixture: %v / %v", helloErr, nestedErr)
	}

	engine, err := backup.New(fr, backup.Options{
		LocalRoot: fixture,
		Root:      root,
		StatePath: state,
	})
	if err != nil {
		fatal("backup.New: %v", err)
	}
	res, err := engine.Run(ctx)
	if err != nil {
		check("first sync uploaded 2 files and created 1 folder", false)
		fatal("first Run: %v", err)
	}
	check("first sync uploaded 2 files and created 1 folder",
		res.Folders == 1 && res.Uploaded == 2 && len(res.Failed) == 0)

	wantPaths := []string{"docs", "docs/nested.txt", "hello.txt"}
	check("remote tree has hello.txt, docs and docs/nested.txt",
		slices.Equal(fr.remotePaths(root), wantPaths))

	body1, ok1 := fr.contentAt(root, "hello.txt")
	body2, ok2 := fr.contentAt(root, "docs/nested.txt")
	check("uploaded bytes match the fixture files",
		ok1 && ok2 && bytes.Equal(body1, hello) && bytes.Equal(body2, nested) &&
			res.Bytes == int64(len(hello)+len(nested)))

	idx, idxErr := backup.LoadIndex(state)
	_, statErr := os.Stat(state)
	check("state index written to temp dir with 3 entries",
		idxErr == nil && statErr == nil && len(idx.Entries) == 3)

	uploadsBefore := fr.uploadCount()
	createdBefore := fr.createdCount()
	engine2, err := backup.New(fr, backup.Options{
		LocalRoot: fixture,
		Root:      root,
		StatePath: state,
	})
	if err != nil {
		fatal("backup.New (second run): %v", err)
	}
	res2, err := engine2.Run(ctx)
	check("second sync with the saved index is a no-op",
		err == nil && res2.Pending() == 0 && res2.Unchanged == 2 &&
			fr.uploadCount() == uploadsBefore && fr.createdCount() == createdBefore)

	newHello := append(append([]byte(nil), hello...), []byte("edited in full gate\n")...)
	writeErr := os.WriteFile(filepath.Join(fixture, "hello.txt"), newHello, 0o644)
	engine3, err := backup.New(fr, backup.Options{
		LocalRoot: fixture,
		Root:      root,
		StatePath: state,
	})
	if err != nil {
		fatal("backup.New (revision run): %v", err)
	}
	res3, err := engine3.Run(ctx)
	revBody, revOK := fr.contentAt(root, "hello.txt")
	check("local edit uploads one revision and updates remote content",
		writeErr == nil && err == nil && res3.Revised == 1 && revOK &&
			bytes.Equal(revBody, newHello) && fr.revisionCount() == 1)

	cryptoDB := filepath.Join(cacheDir, "crypto.db")
	entityDB := filepath.Join(cacheDir, "entities.db")
	key := []byte("0123456789abcdef0123456789abcdef")
	payload := []byte(`{"link_id":"n1","name":"hello.txt"}`)
	cacheOK := false
	c, openErr := cache.OpenWithKey(cryptoDB, entityDB, key)
	if openErr == nil {
		setErr := c.SetEntity("fullgate", "node", "n1", payload, time.Hour)
		got, found, getErr := c.GetEntity("fullgate", "node", "n1", time.Now())
		closeErr := c.Close()
		if setErr == nil && getErr == nil && found && bytes.Equal(got, payload) && closeErr == nil {
			c2, reopenErr := cache.OpenWithKey(cryptoDB, entityDB, key)
			if reopenErr == nil {
				got2, found2, getErr2 := c2.GetEntity("fullgate", "node", "n1", time.Now())
				closeErr2 := c2.Close()
				cacheOK = getErr2 == nil && found2 && bytes.Equal(got2, payload) && closeErr2 == nil
			}
		}
	}
	check("encrypted SQLite cache round-trips an entity across reopen", cacheOK)

	if failedChecks > 0 {
		os.Exit(1)
	}
}
GOEOF

step "build full-smoke binary against hadron module"
build_out="$tmp/build.out"
build_rc=0
if (cd "$tmp/smoke" && GOPROXY=off GOFLAGS=-mod=mod GOTOOLCHAIN=local go build -o "$tmp/full-smoke" .) >"$build_out" 2>&1; then
    build_rc=0
else
    build_rc=$?
fi
if [[ "$build_rc" -ne 0 ]]; then
    cat "$build_out" >&2
    record "go build full-smoke binary in temp dir" 1
    finish 1
fi
record "go build full-smoke binary in temp dir" 0

step "run end-to-end sync and encrypted cache smoke against temp fixture"
harness_out="$tmp/harness.out"
harness_rc=0
if env -i PATH="$PATH" HOME="$tmp/home" XDG_CONFIG_HOME="$tmp/config" \
    XDG_CACHE_HOME="$tmp/cache" TMPDIR="$tmp" \
    "$tmp/full-smoke" "$tmp/fixture" "$state" "$tmp/cache" >"$harness_out" 2>&1; then
    harness_rc=0
else
    harness_rc=$?
fi

saw_fail=0
if [[ -s "$harness_out" ]]; then
    while IFS= read -r line; do
        case "$line" in
            PASS\ *)
                ok "${line#PASS }"
                passed=$((passed + 1))
                ;;
            FAIL\ *)
                fail "${line#FAIL }"
                failed=$((failed + 1))
                saw_fail=1
                ;;
            *)
                printf '%s\n' "$line" >&2
                ;;
        esac
    done < "$harness_out"
fi
if [[ "$harness_rc" -ne 0 && "$saw_fail" -eq 0 ]]; then
    cat "$harness_out" >&2
    record "smoke harness completed its checks" 1
elif [[ "$harness_rc" -ne 0 ]]; then
    cat "$harness_out" >&2
fi

step "verify temp fixture isolation"
if [[ -s "$tmp/cache/crypto.db" && -s "$tmp/cache/entities.db" ]]; then
    record "cache databases written inside temp dir" 0
else
    record "cache databases written inside temp dir" 1
fi
if [[ -s "$state" ]]; then
    record "state index written inside temp dir" 0
else
    record "state index written inside temp dir" 1
fi
if [[ -z "$(find "$tmp/home" -mindepth 1 -print -quit)" ]]; then
    record "temp HOME stayed empty" 0
else
    record "temp HOME stayed empty" 1
fi
if [[ -f "$tmp/fixture/docs/nested.txt" ]]; then
    record "fixture files stayed inside temp dir" 0
else
    record "fixture files stayed inside temp dir" 1
fi

step "clean up temp fixture"
if rm -rf -- "$tmp"; then
    tmp=""
    ok "removed temp fixture"
else
    record "removed temp fixture" 1
fi

if [[ "$failed" -gt 0 ]]; then
    finish 1
fi
finish 0
