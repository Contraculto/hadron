package backup

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/drive"
)

// fakeRemote is an in-memory Proton Drive folder tree.
type fakeRemote struct {
	mu        sync.Mutex
	seq       int
	byID      map[string]*drive.Node
	children  map[string][]*drive.Node // parent link ID -> children
	created   []string                 // folder names, in call order
	uploads   []string                 // "<parent>/<name>", in call order
	revisions []string                 // file names, in call order
	trashed   []string                 // file names, in call order
	downloads []string                 // file names, in call order
	content   map[string][]byte        // link ID -> plaintext
	revSeq    int

	// listedSizeDelta is added to every file size reported by List, to mimic
	// Proton reporting stored (encrypted) sizes.
	listedSizeDelta int64
	// listCalls counts List invocations per parent link ID.
	listCalls map[string]int

	// uploadOptLens and revisionOptLens record how many TransferOptions each
	// upload / upload-revision call received, in call order.
	uploadOptLens   []int
	revisionOptLens []int
	// failOn maps a local file's remote name to the error its upload returns.
	failOn map[string]error
	// unauthorized makes every upload fail with api.ErrUnauthorized.
	unauthorized bool
	// beforeUpload, when set, runs at the start of every Upload call.
	beforeUpload func()
}

func newFakeRemote(root *drive.Node) *fakeRemote {
	return &fakeRemote{
		byID:      map[string]*drive.Node{root.LinkID: root},
		children:  map[string][]*drive.Node{root.LinkID: nil},
		content:   map[string][]byte{},
		listCalls: map[string]int{},
		failOn:    map[string]error{},
	}
}

func (f *fakeRemote) List(_ context.Context, parent *drive.Node) ([]*drive.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.listCalls == nil {
		f.listCalls = map[string]int{}
	}
	f.listCalls[parent.LinkID]++
	kids := make([]*drive.Node, 0, len(f.children[parent.LinkID]))
	for _, k := range f.children[parent.LinkID] {
		cp := *k // copies: the delta must not accumulate in the stored node
		if cp.Type == drive.NodeTypeFile {
			cp.Size += f.listedSizeDelta
		}
		kids = append(kids, &cp)
	}
	sort.Slice(kids, func(i, j int) bool { return kids[i].Name < kids[j].Name })
	return kids, nil
}

func (f *fakeRemote) CreateFolder(_ context.Context, parent *drive.Node, name string) (*drive.Node, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.newNode(parent, name, drive.NodeTypeFolder)
	f.created = append(f.created, name)
	return n, nil
}

func (f *fakeRemote) Upload(ctx context.Context, parent *drive.Node, name string, r io.Reader, opts ...drive.TransferOption) (*drive.Node, error) {
	f.mu.Lock()
	hook := f.beforeUpload
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	body, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failFor(name); err != nil {
		return nil, err
	}
	n := f.newNode(parent, name, drive.NodeTypeFile)
	n.Size = int64(len(body))
	f.revSeq++
	n.RevisionID = fmt.Sprintf("rev%d", f.revSeq)
	f.content[n.LinkID] = body
	f.uploads = append(f.uploads, name)
	f.uploadOptLens = append(f.uploadOptLens, len(opts))
	return n, nil
}

func (f *fakeRemote) UploadRevision(_ context.Context, existing *drive.Node, r io.Reader, opts ...drive.TransferOption) (*drive.Node, error) {
	body, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.failFor(existing.Name); err != nil {
		return nil, err
	}
	existing.Size = int64(len(body))
	f.revSeq++
	existing.RevisionID = fmt.Sprintf("rev%d", f.revSeq)
	f.content[existing.LinkID] = body
	f.revisions = append(f.revisions, existing.Name)
	f.revisionOptLens = append(f.revisionOptLens, len(opts))
	return existing, nil
}

func (f *fakeRemote) Download(_ context.Context, n *drive.Node, _ ...drive.TransferOption) (io.ReadCloser, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	body, ok := f.content[n.LinkID]
	if !ok {
		return nil, fmt.Errorf("no content for %s", n.LinkID)
	}
	f.downloads = append(f.downloads, n.Name)
	return io.NopCloser(bytes.NewReader(body)), nil
}

// putRemoteFile adds a file to the fake tree as if another client uploaded it,
// so tests can simulate remote changes.
func (f *fakeRemote) putRemoteFile(t *testing.T, parent *drive.Node, name string, body []byte) *drive.Node {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	n := f.newNode(parent, name, drive.NodeTypeFile)
	n.Size = int64(len(body))
	f.revSeq++
	n.RevisionID = fmt.Sprintf("rev%d", f.revSeq)
	f.content[n.LinkID] = body
	return n
}

// putRemoteFolder adds a folder as if another client created it.
func (f *fakeRemote) putRemoteFolder(t *testing.T, parent *drive.Node, name string) *drive.Node {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.newNode(parent, name, drive.NodeTypeFolder)
}

// putRemoteRevision replaces a file's content as if another client did it.
func (f *fakeRemote) putRemoteRevision(t *testing.T, node *drive.Node, body []byte) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	node.Size = int64(len(body))
	f.revSeq++
	node.RevisionID = fmt.Sprintf("rev%d", f.revSeq)
	f.content[node.LinkID] = body
}

// remoteRename renames a node as if another client did it.
func (f *fakeRemote) remoteRename(node *drive.Node, newName string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	node.Name = newName
}

// remoteTrash removes a node as if another client deleted it.
func (f *fakeRemote) remoteTrash(t *testing.T, node *drive.Node) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for pid, kids := range f.children {
		for i, k := range kids {
			if k.LinkID == node.LinkID {
				f.children[pid] = append(kids[:i:i], kids[i+1:]...)
				return
			}
		}
	}
	t.Fatalf("remoteTrash: node %s not found", node.LinkID)
}

func (f *fakeRemote) Trash(_ context.Context, n *drive.Node) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	parentID := ""
	for pid, kids := range f.children {
		for i, k := range kids {
			if k.LinkID == n.LinkID {
				parentID = pid
				f.children[pid] = append(kids[:i:i], kids[i+1:]...)
				break
			}
		}
	}
	if parentID == "" {
		return fmt.Errorf("trash: node %s not found", n.LinkID)
	}
	delete(f.byID, n.LinkID)
	f.trashed = append(f.trashed, n.Name)
	return nil
}

// failFor returns the injected error for name, if any. Callers hold f.mu.
func (f *fakeRemote) failFor(name string) error {
	if f.unauthorized {
		return api.ErrUnauthorized
	}
	return f.failOn[name]
}

// newNode creates and registers a child node. Callers hold f.mu.
func (f *fakeRemote) newNode(parent *drive.Node, name string, typ int) *drive.Node {
	f.seq++
	n := &drive.Node{
		ShareID:  parent.ShareID,
		VolumeID: parent.VolumeID,
		LinkID:   fmt.Sprintf("n%d", f.seq),
		Name:     name,
		Type:     typ,
	}
	f.byID[n.LinkID] = n
	f.children[parent.LinkID] = append(f.children[parent.LinkID], n)
	f.children[n.LinkID] = nil
	return n
}

// remotePaths returns the slash-separated paths of every node under root.
func (f *fakeRemote) remotePaths(t *testing.T, root *drive.Node) []string {
	t.Helper()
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

// rootNode returns a fake remote folder usable as a backup root.
func rootNode() *drive.Node {
	return &drive.Node{ShareID: "s1", VolumeID: "v1", LinkID: "root", Name: "root", Type: drive.NodeTypeFolder}
}

// writeTree creates files (and implicit parent directories) under dir.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
	}
}

// newTestEngine builds an engine over a temp index path.
func newTestEngine(t *testing.T, remote Remote, localDir, statePath string, mut func(*Options)) *Engine {
	t.Helper()
	opts := Options{
		LocalRoot: localDir,
		Root:      rootNode(),
		StatePath: statePath,
	}
	if mut != nil {
		mut(&opts)
	}
	e, err := New(remote, opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

// itemRels extracts the relative paths of a planned item slice.
func itemRels(items []Item) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Rel
	}
	return out
}

// conflictRels extracts the relative paths of conflicts.
func conflictRels(cs []Conflict) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.Rel
	}
	return out
}

func joinStrings(s []string) string { return strings.Join(s, ",") }

// listCallsFor returns how many List calls hit parent link ID, thread-safe.
func (f *fakeRemote) listCallsFor(linkID string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listCalls[linkID]
}
