package backup

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Contraculto/hadron/drive"
)

func TestUnsafeRemoteNameTable(t *testing.T) {
	unsafe := []string{
		"", ".", "..",
		"a/b", `a\b`, "a:b", "http:foo", "foo:bar.txt",
		"trail.", "trail ", "foo. ", " .",
		"ctrl\x00name", "ctrl\x01name", "tab\tname", "newline\nname", "del\x7fname",
		"CON", "con", "Con", "PRN", "prn", "AUX", "aux", "NUL", "nul",
		"COM1", "com1", "COM9", "com9", "LPT1", "lpt1", "LPT9", "lpt9",
		"NUL.txt", "con.foo.bar", "LPT3.tar.gz", "COM1.log",
	}
	for _, name := range unsafe {
		if !unsafeRemoteName(name) {
			t.Errorf("unsafeRemoteName(%q) = false, want true", name)
		}
	}

	safe := []string{
		".gitignore", ".hidden", "a..b", "..a", "foo-bar", "résumé.txt",
		"COM0", "LPT0", "COM10", "LPT10", "CONSOL.txt", "NULS.txt",
		"normal.txt", "with space in middle.txt", "a.b",
	}
	for _, name := range safe {
		if unsafeRemoteName(name) {
			t.Errorf("unsafeRemoteName(%q) = true, want false", name)
		}
	}
}

func TestUnsafeRelPathTable(t *testing.T) {
	for _, rel := range []string{
		"", "/abs.txt", "rel/", "a//b.txt", ".", "..",
		"dir/a:b/file.txt", "dir/CON.txt/file", "foo./bar.txt", "dir/../file.txt",
		`dir\evil/file.txt`, "dir/\x01bad",
	} {
		if !unsafeRelPath(rel) {
			t.Errorf("unsafeRelPath(%q) = false, want true", rel)
		}
	}
	for _, rel := range []string{
		"ok.txt", "dir/ok.txt", ".gitignore", "a/.hidden/b.txt", "a..b/c..d.txt",
		"résumé.txt", "dir/nested/foo-bar.txt",
	} {
		if unsafeRelPath(rel) {
			t.Errorf("unsafeRelPath(%q) = true, want false", rel)
		}
	}
}

// modTimeSet applies the options to a fresh drive.transferOptions value via
// reflection and reports whether the unexported modTime pointer field ended up
// set. IsNil and Call on the function are permitted without unsafe.
func modTimeSet(opts []drive.TransferOption) (set bool, nonNil int) {
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		nonNil++
		v := reflect.ValueOf(opt)
		arg := reflect.New(v.Type().In(0).Elem())
		v.Call([]reflect.Value{arg})
		field := arg.Elem().FieldByName("modTime")
		if field.IsValid() && !field.IsNil() {
			set = true
		}
	}
	return set, nonNil
}

type capturingRemote struct {
	Remote
	uploadOpts   [][]drive.TransferOption
	revisionOpts [][]drive.TransferOption
}

func (c *capturingRemote) Upload(ctx context.Context, parent *drive.Node, name string, r io.Reader, opts ...drive.TransferOption) (*drive.Node, error) {
	c.uploadOpts = append(c.uploadOpts, opts)
	return c.Remote.Upload(ctx, parent, name, r, opts...)
}

func (c *capturingRemote) UploadRevision(ctx context.Context, f *drive.Node, r io.Reader, opts ...drive.TransferOption) (*drive.Node, error) {
	c.revisionOpts = append(c.revisionOpts, opts)
	return c.Remote.UploadRevision(ctx, f, r, opts...)
}

func TestUploadSendsModificationTimeFromScannedMtime(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"a.txt": "v1"})
	mtime := time.Date(2024, 3, 4, 5, 6, 7, 0, time.UTC)
	if err := os.Chtimes(filepath.Join(local, "a.txt"), mtime, mtime); err != nil {
		t.Fatal(err)
	}
	fr := newFakeRemote(rootNode())
	capture := &capturingRemote{Remote: fr}
	statePath := filepath.Join(t.TempDir(), "index.json")
	e := newTestEngine(t, capture, local, statePath, nil)

	res, err := e.Run(context.Background())
	if err != nil || res.Uploaded != 1 || len(capture.uploadOpts) != 1 {
		t.Fatalf("initial Run: res=%+v err=%v capturedUploads=%d", res, err, len(capture.uploadOpts))
	}
	if set, n := modTimeSet(capture.uploadOpts[0]); !set || n != 2 {
		t.Fatalf("upload with mtime: modTime set=%v nonNil=%d, want set=true nonNil=2", set, n)
	}

	writeTree(t, local, map[string]string{"a.txt": "v2-longer"})
	if err := os.Chtimes(filepath.Join(local, "a.txt"), mtime.Add(time.Hour), mtime.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	res, err = e.Run(context.Background())
	if err != nil || res.Revised != 1 || len(capture.revisionOpts) != 1 {
		t.Fatalf("revision Run: res=%+v err=%v capturedRevisions=%d", res, err, len(capture.revisionOpts))
	}
	if set, n := modTimeSet(capture.revisionOpts[0]); !set || n != 2 {
		t.Fatalf("revision with mtime: modTime set=%v nonNil=%d, want set=true nonNil=2", set, n)
	}

	// A zero mtime omits WithModificationTime: only WithProgress remains.
	existing := fr.byID["n1"]
	capture.uploadOpts, capture.revisionOpts = nil, nil
	if _, err := e.upload(context.Background(), Item{Rel: "a.txt", Size: 2, ModTime: 0}, rootNode(), "zero.txt", nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.upload(context.Background(), Item{Rel: "a.txt", Size: 2, ModTime: 0}, nil, "", existing, nil); err != nil {
		t.Fatal(err)
	}
	if set, n := modTimeSet(capture.uploadOpts[0]); set || n != 1 {
		t.Fatalf("zero-mtime upload: modTime set=%v nonNil=%d, want set=false nonNil=1", set, n)
	}
	if set, n := modTimeSet(capture.revisionOpts[0]); set || n != 1 {
		t.Fatalf("zero-mtime revision: modTime set=%v nonNil=%d, want set=false nonNil=1", set, n)
	}
}

func TestRunSkipsCrossPlatformHostileRemoteNames(t *testing.T) {
	local := t.TempDir()
	writeTree(t, local, map[string]string{"keep.txt": "local"})
	fr := newFakeRemote(rootNode())
	dir := fr.putRemoteFolder(t, rootNode(), "dir")
	fr.putRemoteFile(t, dir, "a:b", []byte("colon"))
	fr.putRemoteFile(t, dir, "CON.txt", []byte("device"))
	fr.putRemoteFile(t, dir, "trail.", []byte("dot"))
	fr.putRemoteFile(t, dir, "trail ", []byte("space"))
	fr.putRemoteFile(t, dir, "ok.txt", []byte("ok"))

	var logs []string
	res, err := newTwoWay(t, fr, local, "", func(o *Options) {
		o.DeleteLocal = true
		o.DeleteRemote = true
		o.Log = func(m string) { logs = append(logs, m) }
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	for _, name := range []string{"a:b", "CON.txt", "trail.", "trail "} {
		if _, statErr := os.Lstat(filepath.Join(local, "dir", name)); !os.IsNotExist(statErr) {
			t.Fatalf("unsafe remote file %q was written locally: %v", name, statErr)
		}
	}
	if got := readLocal(t, filepath.Join(local, "keep.txt")); got != "local" {
		t.Fatalf("local keep.txt = %q", got)
	}
	if got := readLocal(t, filepath.Join(local, "dir", "ok.txt")); got != "ok" {
		t.Fatalf("dir/ok.txt = %q, want downloaded", got)
	}
	if res.DeletedLocal != 0 || res.Deleted != 0 || len(fr.trashed) != 0 || len(res.Failed) != 0 {
		t.Fatalf("res = %+v, trashed = %v", res, fr.trashed)
	}
	remotePaths := fr.remotePaths(t, rootNode())
	for _, want := range []string{"dir", "dir/ok.txt", "dir/a:b", "dir/CON.txt", "dir/trail.", "dir/trail ", "keep.txt"} {
		if !containsStr(remotePaths, want) {
			t.Fatalf("remote path %q missing from %v", want, remotePaths)
		}
	}
	joined := strings.Join(logs, "\n")
	for _, want := range []string{`"a:b"`, `"CON.txt"`, `"trail."`, `"trail "`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("logs %q do not mention skipped name %s", joined, want)
		}
	}
}

func TestRunIndexedRenameToHostileRemoteNameKeepsLocalFile(t *testing.T) {
	local, statePath, fr := seedSyncedPair(t, map[string]string{"report.txt": "data"})
	node := remoteFileByName(t, fr, rootNode(), "report.txt")
	fr.remoteRename(node, "CON.txt")

	res, err := newTwoWay(t, fr, local, statePath, func(o *Options) {
		o.DeleteLocal = true
		o.DeleteRemote = true
	}).Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.DeletedLocal != 0 || res.Deleted != 0 || len(fr.trashed) != 0 {
		t.Fatalf("res = %+v, trashed = %v", res, fr.trashed)
	}
	if got := readLocal(t, filepath.Join(local, "report.txt")); got != "data" {
		t.Fatalf("local report.txt = %q, want kept", got)
	}
}

func TestRunSkipsCrossPlatformHostileLocalNamesAndKeepsRemote(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows forbids trailing dots and colons in local file names")
	}
	for _, mode := range []string{"mirror", "twoway"} {
		t.Run(mode, func(t *testing.T) {
			local := t.TempDir()
			names := []string{"foo.", "a:b", "CON.txt"}
			files := map[string]string{"ok.txt": "ok"}
			for _, n := range names {
				files[n] = "body-" + n
			}
			writeTree(t, local, files)

			fr := newFakeRemote(rootNode())
			entries := map[string]Entry{}
			for _, n := range names {
				remoteNode := fr.putRemoteFile(t, rootNode(), n, []byte(files[n]))
				fi, err := os.Stat(filepath.Join(local, n))
				if err != nil {
					t.Fatal(err)
				}
				entries[n] = entryForNode(remoteNode, fi.Size(), fi.ModTime().UnixNano())
			}
			statePath := filepath.Join(t.TempDir(), "index.json")
			if err := (&Index{path: statePath, dirty: true, Entries: entries}).Save(); err != nil {
				t.Fatal(err)
			}

			var logs []string
			mut := func(o *Options) {
				o.DeleteRemote = true
				o.DeleteLocal = mode == "twoway"
				o.Log = func(m string) { logs = append(logs, m) }
			}
			var res Result
			var err error
			if mode == "twoway" {
				res, err = newTwoWay(t, fr, local, statePath, mut).Run(context.Background())
			} else {
				res, err = newTestEngine(t, fr, local, statePath, mut).Run(context.Background())
			}
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			if res.Deleted != 0 || res.DeletedLocal != 0 || res.Uploaded != 1 || res.Revised != 0 || len(fr.trashed) != 0 {
				t.Fatalf("res = %+v, trashed = %v", res, fr.trashed)
			}
			if len(fr.uploads) != 1 || fr.uploads[0] != "ok.txt" {
				t.Fatalf("uploads = %v, want only safe ok.txt uploaded", fr.uploads)
			}
			for _, n := range names {
				if got := readLocal(t, filepath.Join(local, n)); got != "body-"+n {
					t.Fatalf("local %q = %q", n, got)
				}
			}
			remotePaths := fr.remotePaths(t, rootNode())
			for _, want := range []string{"foo.", "a:b", "CON.txt"} {
				if !containsStr(remotePaths, want) {
					t.Fatalf("remote %q was lost: %v", want, remotePaths)
				}
			}
			joined := strings.Join(logs, "\n")
			for _, want := range []string{`"foo."`, `"a:b"`, `"CON.txt"`} {
				if !strings.Contains(joined, want) {
					t.Fatalf("logs %q do not mention local skip %s", joined, want)
				}
			}
		})
	}
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
