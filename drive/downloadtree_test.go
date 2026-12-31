package drive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Contraculto/hadron/crypto"
)

// makeFolderLink builds a folder child link encrypted to the world root key.
func makeFolderLink(t *testing.T, w *world, id, name string) (map[string]any, *crypto.Keyring) {
	t.Helper()
	pass := crypto.RandomPassphrase(32)
	_, armor, err := crypto.GenerateNodeKey("sub", pass)
	if err != nil {
		t.Fatal(err)
	}
	kr, err := crypto.UnlockNodeKey(armor, pass)
	if err != nil {
		t.Fatal(err)
	}
	nameMsg, err := w.rootKR.EncryptArmored([]byte(name), nil)
	if err != nil {
		t.Fatal(err)
	}
	passMsg, err := w.rootKR.EncryptArmored(pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := w.addrKR.SignDetached(pass)
	if err != nil {
		t.Fatal(err)
	}
	hashKey := crypto.RandomPassphrase(32)
	hkMsg, err := kr.EncryptArmored(hashKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"LinkID": id, "ParentLinkID": w.rootID, "Type": 1, "State": 1,
		"Name": nameMsg, "NodeKey": armor, "NodePassphrase": passMsg,
		"NodePassphraseSignature": sig, "SignatureEmail": w.addrEmail,
		"FolderProperties": map[string]any{"NodeHashKey": hkMsg},
	}, kr
}

// makeFileLink builds a file child link encrypted to parentKR. The returned
// block hash and encrypted data are what the block endpoint must serve.
func makeFileLink(t *testing.T, w *world, parentID string, parentKR *crypto.Keyring, id, name, revID string, plaintext []byte) (link map[string]any, blockHash string, encData []byte) {
	t.Helper()
	nodePass := crypto.RandomPassphrase(32)
	_, nodeArmor, err := crypto.GenerateNodeKey("filenode", nodePass)
	if err != nil {
		t.Fatal(err)
	}
	nodeKR, err := crypto.UnlockNodeKey(nodeArmor, nodePass)
	if err != nil {
		t.Fatal(err)
	}
	passMsg, err := parentKR.EncryptArmored(nodePass, nil)
	if err != nil {
		t.Fatal(err)
	}
	passSig, err := w.addrKR.SignDetached(nodePass)
	if err != nil {
		t.Fatal(err)
	}
	nameMsg, err := parentKR.EncryptArmored([]byte(name), nil)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := crypto.GenerateSessionKey()
	if err != nil {
		t.Fatal(err)
	}
	ckp, err := sk.ArmorKeyPacketBase64(nodeKR)
	if err != nil {
		t.Fatal(err)
	}
	ckpSig, err := nodeKR.SignDetached(sk.Key)
	if err != nil {
		t.Fatal(err)
	}
	encData, err = sk.EncryptBlock(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(encData)
	blockHash = base64.StdEncoding.EncodeToString(sum[:])
	plainSig, err := w.addrKR.SignDetached(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	encSig, err := nodeKR.EncryptArmored([]byte(plainSig), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Size fields carry the encrypted block byte count, as the live server
	// reports them (see the Note in list.go); plaintext length differs by the
	// PGP overhead.
	link = map[string]any{
		"LinkID": id, "ParentLinkID": parentID, "Type": NodeTypeFile, "State": 1,
		"Name": nameMsg, "Size": len(encData),
		"NodeKey": nodeArmor, "NodePassphrase": passMsg, "NodePassphraseSignature": passSig,
		"SignatureEmail": w.addrEmail,
		"FileProperties": map[string]any{
			"ContentKeyPacket":          ckp,
			"ContentKeyPacketSignature": ckpSig,
			"ActiveRevision":            map[string]any{"ID": revID, "Size": len(encData), "State": 1},
		},
	}
	link["_encSig"] = encSig
	return link, blockHash, encData
}

// treeServer builds a two-level remote tree: root has top.txt and sub/, sub
// has data.bin. Every file gets its own revision and block route.
func treeServer(t *testing.T, w *world, topText, nested []byte, failBlock string) (*httptest.Server, map[string][]byte) {
	t.Helper()
	subLink, subKR := makeFolderLink(t, w, "sub1", "sub")
	topLink, topHash, topEnc := makeFileLink(t, w, w.rootID, w.rootKR, "top1", "top.txt", "revtop", topText)
	deepLink, deepHash, deepEnc := makeFileLink(t, w, "sub1", subKR, "deep1", "data.bin", "revdeep", nested)
	topSig := topLink["_encSig"].(string)
	deepSig := deepLink["_encSig"].(string)
	delete(topLink, "_encSig")
	delete(deepLink, "_encSig")

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "top1", "sub1"))
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/sub1/children", coreChildrenHandler(t, "deep1"))
	mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(topLink, subLink, deepLink), true))
	for _, f := range []struct {
		id, rev string
		hash    string
		sig     string
		size    int
	}{
		{"top1", "revtop", topHash, topSig, len(topText)},
		{"deep1", "revdeep", deepHash, deepSig, len(nested)},
	} {
		f := f
		manifestSig := manifestSigForHashes(t, w, f.hash)
		mux.HandleFunc("/drive/v2/volumes/vol1/files/"+f.id+"/revisions/"+f.rev, func(rw http.ResponseWriter, r *http.Request) {
			blocksOut := []map[string]any{}
			if r.URL.Query().Get("FromBlockIndex") == "1" {
				blocksOut = []map[string]any{{
					"Index": 1, "BareURL": srv.URL + "/blocks/" + f.id + "/1",
					"Token": "tok-" + f.id, "Hash": f.hash, "EncSignature": f.sig,
				}}
			}
			b, _ := json.Marshal(map[string]any{"Code": 1000, "Revision": map[string]any{
				"ID": f.rev, "State": 1, "Size": f.size, "ManifestSignature": manifestSig,
				"SignatureEmail": w.addrEmail, "Blocks": blocksOut,
			}})
			_, _ = rw.Write(b)
		})
		body := topEnc
		if f.id == "deep1" {
			body = deepEnc
		}
		mux.HandleFunc("/blocks/"+f.id+"/1", func(rw http.ResponseWriter, r *http.Request) {
			if f.id == failBlock {
				rw.WriteHeader(http.StatusNotFound)
				return
			}
			if r.Header.Get("pm-storage-token") != "tok-"+f.id {
				rw.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = rw.Write(body)
		})
	}
	srv = w.newServer(t, func(extra *http.ServeMux) {
		for _, p := range []string{"/drive/v2/volumes/vol1/folders/" + w.rootID + "/children",
			"/drive/v2/volumes/vol1/folders/sub1/children", "/drive/v2/volumes/vol1/links"} {
			extra.Handle(p, mux)
		}
		for _, p := range []string{
			"/drive/v2/volumes/vol1/files/top1/revisions/revtop",
			"/drive/v2/volumes/vol1/files/deep1/revisions/revdeep",
			"/blocks/top1/1", "/blocks/deep1/1",
		} {
			extra.Handle(p, mux)
		}
	})
	return srv, map[string][]byte{"top.txt": topText, "sub/data.bin": nested}
}

func TestDownloadTreeRoundTrip(t *testing.T) {
	w := newWorld(t)
	top, nested := []byte("top file\n"), bytes.Repeat([]byte("nested-"), 100)
	srv, want := treeServer(t, w, top, nested, "")
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	res, err := c.DownloadTree(context.Background(), root, dst, DownloadTreeOptions{})
	if err != nil {
		t.Fatalf("DownloadTree: %v", err)
	}
	if len(res.Failed) != 0 || len(res.Skipped) != 0 {
		t.Fatalf("result = %+v", res)
	}
	if len(res.Downloaded) != 2 {
		t.Fatalf("downloaded = %v", res.Downloaded)
	}
	for rel, body := range want {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("%s: content mismatch (%d bytes)", rel, len(got))
		}
		if fi, err := os.Stat(filepath.Join(dst, filepath.FromSlash(rel))); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: perm = %v, want 0600 (err=%v)", rel, fi, err)
		}
	}
	if res.Bytes != int64(len(top)+len(nested)) {
		t.Fatalf("bytes = %d", res.Bytes)
	}
	// No temporary files survive a clean run.
	var parts []string
	if err := filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
		if err == nil && filepath.Ext(p) == ".part" {
			parts = append(parts, p)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk downloaded tree: %v", err)
	}
	if len(parts) != 0 {
		t.Fatalf("leftover temp files: %v", parts)
	}
}

func TestDownloadTreeSkipsExistingUnlessOverwrite(t *testing.T) {
	w := newWorld(t)
	srv, _ := treeServer(t, w, []byte("new top"), []byte("new nested"), "")
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	existing := filepath.Join(dst, "top.txt")
	if err := os.WriteFile(existing, []byte("local edit"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := c.DownloadTree(context.Background(), root, dst, DownloadTreeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.Skipped; len(got) != 1 || got[0] != "top.txt" {
		t.Fatalf("skipped = %v", got)
	}
	if b, _ := os.ReadFile(existing); string(b) != "local edit" {
		t.Fatalf("existing file was overwritten: %q", b)
	}

	res, err = c.DownloadTree(context.Background(), root, dst, DownloadTreeOptions{Overwrite: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) != 0 || len(res.Downloaded) != 2 {
		t.Fatalf("result = %+v", res)
	}
	if b, _ := os.ReadFile(existing); string(b) != "new top" {
		t.Fatalf("overwrite did not replace content: %q", b)
	}
}

func TestDownloadTreePerFileFailureContinues(t *testing.T) {
	w := newWorld(t)
	// The nested block 404s, so its download fails after the first file has
	// been written.
	srv, _ := treeServer(t, w, []byte("top"), []byte("nested"), "deep1")
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	dst := t.TempDir()
	res, err := c.DownloadTree(context.Background(), root, dst, DownloadTreeOptions{})
	if err != nil {
		t.Fatalf("tree-level error: %v", err)
	}
	if len(res.Failed) != 1 || res.Failed[0] != "sub/data.bin" {
		t.Fatalf("failed = %v", res.Failed)
	}
	if len(res.Downloaded) != 1 || res.Downloaded[0] != "top.txt" {
		t.Fatalf("downloaded = %v", res.Downloaded)
	}
	if _, err := os.Stat(filepath.Join(dst, "sub", "data.bin")); !os.IsNotExist(err) {
		t.Fatal("failed download left a file under the real name")
	}
	var leftovers []string
	if err := filepath.WalkDir(dst, func(p string, d os.DirEntry, err error) error {
		if err == nil && filepath.Ext(p) == ".part" {
			leftovers = append(leftovers, p)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk downloaded tree: %v", err)
	}
	if len(leftovers) != 0 {
		t.Fatalf("temporary files survived a failed download: %v", leftovers)
	}
}

func TestDownloadTreeReportsProgress(t *testing.T) {
	w := newWorld(t)
	top, nested := []byte("top"), bytes.Repeat([]byte("x"), 64)
	srv, _ := treeServer(t, w, top, nested, "")
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var seen []TreeProgress
	_, err = c.DownloadTree(context.Background(), root, t.TempDir(), DownloadTreeOptions{
		Progress: func(p TreeProgress) { seen = append(seen, p) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 {
		t.Fatal("no progress reported")
	}
	last := seen[len(seen)-1]
	// BytesDone counts decrypted plaintext exactly; BytesTotal is the sum of
	// the server's encrypted sizes, so it overshoots by the PGP overhead.
	if last.FilesTotal != 2 || last.BytesDone != int64(len(top)+len(nested)) {
		t.Fatalf("last progress = %+v", last)
	}
	if last.BytesTotal < last.BytesDone {
		t.Fatalf("last progress = %+v", last)
	}
	names := []string{}
	for _, p := range seen {
		names = append(names, p.CurrentFile)
	}
	sort.Strings(names)
	if names[0] != "sub/data.bin" && names[0] != "top.txt" {
		t.Fatalf("unexpected current files: %v", names)
	}
}

func TestDownloadTreeRejectsNonFolder(t *testing.T) {
	w := newWorld(t)
	srv, _ := treeServer(t, w, []byte("a"), []byte("b"), "")
	defer srv.Close()
	c := w.newClient(t, srv)
	if _, err := c.DownloadTree(context.Background(), &Node{Type: NodeTypeFile}, t.TempDir(), DownloadTreeOptions{}); err == nil {
		t.Fatal("expected an error for a non-folder root")
	}
}

// unsafeTreeServer serves a tree with hostile names: a ".." folder whose child
// must never be reached, a file named "a/b", and a file named ".", next to
// normal content. The escape routes exist so an unsanitized walk would really
// write outside the target.
func unsafeTreeServer(t *testing.T, w *world, okText, nestedText []byte) *httptest.Server {
	t.Helper()
	dotdotLink, dotdotKR := makeFolderLink(t, w, "dotdot1", "..")
	subLink, subKR := makeFolderLink(t, w, "sub1", "sub")
	okLink, okHash, okEnc := makeFileLink(t, w, w.rootID, w.rootKR, "ok1", "ok.txt", "revok", okText)
	slashLink, _, _ := makeFileLink(t, w, w.rootID, w.rootKR, "slash1", "a/b", "revslash", []byte("slash"))
	dotLink, _, _ := makeFileLink(t, w, w.rootID, w.rootKR, "dot1", ".", "revdot", []byte("dot"))
	evilLink, evilHash, evilEnc := makeFileLink(t, w, "dotdot1", dotdotKR, "evil1", "evil.txt", "redevil", []byte("escape"))
	nestedLink, nestedHash, nestedEnc := makeFileLink(t, w, "sub1", subKR, "nest1", "nested.txt", "revnest", nestedText)

	bodies := map[string][]byte{"ok1": okEnc, "evil1": evilEnc, "nest1": nestedEnc}
	files := []struct {
		id, rev, hash string
		size          int
		link          map[string]any
	}{
		{"ok1", "revok", okHash, len(okText), okLink},
		{"slash1", "revslash", "", 0, slashLink},
		{"dot1", "revdot", "", 0, dotLink},
		{"evil1", "redevil", evilHash, len("escape"), evilLink},
		{"nest1", "revnest", nestedHash, len(nestedText), nestedLink},
	}

	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/"+w.rootID+"/children", coreChildrenHandler(t, "ok1", "dotdot1", "slash1", "dot1", "sub1"))
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/dotdot1/children", coreChildrenHandler(t, "evil1"))
	mux.HandleFunc("/drive/v2/volumes/vol1/folders/sub1/children", coreChildrenHandler(t, "nest1"))
	mux.HandleFunc("POST /drive/v2/volumes/vol1/links", coreLinksPostHandler(t, coreLinksByID(
		okLink, dotdotLink, slashLink, dotLink, subLink, evilLink, nestedLink,
	), true))
	paths := []string{
		"/drive/v2/volumes/vol1/folders/" + w.rootID + "/children",
		"/drive/v2/volumes/vol1/folders/dotdot1/children",
		"/drive/v2/volumes/vol1/folders/sub1/children",
		"/drive/v2/volumes/vol1/links",
	}
	for _, f := range files {
		f := f
		sig, _ := f.link["_encSig"].(string)
		delete(f.link, "_encSig")
		manifestSig := manifestSigForHashes(t, w, f.hash)
		mux.HandleFunc("/drive/v2/volumes/vol1/files/"+f.id+"/revisions/"+f.rev, func(rw http.ResponseWriter, r *http.Request) {
			blocksOut := []map[string]any{}
			if r.URL.Query().Get("FromBlockIndex") == "1" {
				blocksOut = []map[string]any{{
					"Index": 1, "BareURL": srv.URL + "/blocks/" + f.id + "/1",
					"Token": "tok-" + f.id, "Hash": f.hash, "EncSignature": sig,
				}}
			}
			b, _ := json.Marshal(map[string]any{"Code": 1000, "Revision": map[string]any{
				"ID": f.rev, "State": 1, "Size": f.size, "ManifestSignature": manifestSig,
				"SignatureEmail": w.addrEmail, "Blocks": blocksOut,
			}})
			_, _ = rw.Write(b)
		})
		mux.HandleFunc("/blocks/"+f.id+"/1", func(rw http.ResponseWriter, r *http.Request) {
			_, _ = rw.Write(bodies[f.id])
		})
		paths = append(paths,
			"/drive/v2/volumes/vol1/files/"+f.id+"/revisions/"+f.rev,
			"/blocks/"+f.id+"/1")
	}
	srv = w.newServer(t, func(extra *http.ServeMux) {
		for _, p := range paths {
			extra.Handle(p, mux)
		}
	})
	return srv
}

func TestDownloadTreeSkipsUnsafeNames(t *testing.T) {
	w := newWorld(t)
	okText, nestedText := []byte("ok file\n"), bytes.Repeat([]byte("nested-"), 50)
	srv := unsafeTreeServer(t, w, okText, nestedText)
	defer srv.Close()

	c := w.newClient(t, srv)
	root, err := c.Root(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	dst := filepath.Join(parent, "dst")
	res, err := c.DownloadTree(context.Background(), root, dst, DownloadTreeOptions{})
	if err != nil {
		t.Fatalf("DownloadTree: %v", err)
	}
	if len(res.Failed) != 0 {
		t.Fatalf("failed = %v (%v)", res.Failed, res.Err)
	}
	// Only the safe names were written.
	want := map[string]bool{"ok.txt": true, "sub/nested.txt": true}
	if len(res.Downloaded) != len(want) {
		t.Fatalf("downloaded = %v", res.Downloaded)
	}
	for _, rel := range res.Downloaded {
		if !want[rel] {
			t.Fatalf("downloaded = %v", res.Downloaded)
		}
	}
	// The hostile names were counted as skipped.
	skipped := map[string]bool{}
	for _, rel := range res.Skipped {
		skipped[rel] = true
	}
	for _, rel := range []string{"..", "a/b", "."} {
		if !skipped[rel] {
			t.Fatalf("skipped = %v, want %q in it", res.Skipped, rel)
		}
	}
	// Nothing escaped the target directory.
	if _, err := os.Stat(filepath.Join(parent, "evil.txt")); !os.IsNotExist(err) {
		t.Fatalf("evil.txt escaped the download folder: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, "a", "b")); !os.IsNotExist(err) {
		t.Fatalf("slash name was written: %v", err)
	}
	// Normal content is intact.
	for rel, body := range map[string][]byte{"ok.txt": okText, "sub/nested.txt": nestedText} {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("%s: content mismatch", rel)
		}
	}
	if res.Bytes != int64(len(okText)+len(nestedText)) {
		t.Fatalf("bytes = %d", res.Bytes)
	}
}

// containLocal is the last line of defense: any relative path that would
// escape the download root is an error, never a write.
func TestContainLocalRejectsEscapes(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"../evil", "..", "a/../../b", "/etc/passwd"} {
		if _, err := containLocal(root, rel); err == nil {
			t.Fatalf("containLocal(%q) succeeded, want escape rejected", rel)
		}
	}
	p, err := containLocal(root, "sub/ok.txt")
	if err != nil {
		t.Fatalf("containLocal: %v", err)
	}
	if !strings.HasPrefix(p, root+string(filepath.Separator)) {
		t.Fatalf("containLocal = %q, outside %q", p, root)
	}
}
