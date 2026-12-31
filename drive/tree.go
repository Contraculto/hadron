package drive

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// ConflictAction decides what UploadTree does when a local file's name
// already exists in the target remote folder.
type ConflictAction int

const (
	// SkipExisting leaves the remote file alone (the default).
	SkipExisting ConflictAction = iota
	// OverwriteRevision uploads a new revision onto the existing file.
	OverwriteRevision
)

// TreeOptions tunes UploadTree. All fields are optional.
type TreeOptions struct {
	// OnConflictPrompt, when set and conflicts exist, is called once before
	// anything is uploaded, with the conflicting slash-separated relative
	// paths. The returned action applies to every conflict; a non-nil error
	// aborts the tree. Nil means SkipExisting.
	OnConflictPrompt func(conflicts []string) (ConflictAction, error)
	// Progress is called as the tree advances.
	Progress func(TreeProgress)
}

// TreeProgress reports aggregate tree-upload progress.
type TreeProgress struct {
	CurrentFile string // relative path being uploaded, "" between files
	FilesDone   int
	FilesTotal  int
	BytesDone   int64
	BytesTotal  int64
}

// TreeResult summarizes a finished UploadTree.
type TreeResult struct {
	Uploaded []string // relative paths
	Skipped  []string // conflicts skipped under SkipExisting
	Failed   []string // relative paths that errored; Err is parallel
	Err      []error
}

type treeFile struct {
	rel   string // slash-separated path relative to localRoot
	abs   string
	dir   string // parent directory, "" for top level
	name  string
	size  int64
	mtime time.Time
}

func coreTreeTransferOptions(mtime time.Time, progress ProgressFunc) []TransferOption {
	return []TransferOption{WithProgress(progress), WithModificationTime(mtime)}
}

// splitRel splits a slash-separated relative path into dir and base.
func splitRel(rel string) (dir, base string) {
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		return rel[:i], rel[i+1:]
	}
	return "", rel
}

// remoteFolder is a resolved remote directory: its node plus a lazily
// fetched children listing.
type remoteFolder struct {
	node     *Node
	children []*Node
	loaded   bool
}

// UploadTree uploads the local directory tree at localRoot under parent,
// creating remote folders as needed. Per-file failures are collected in the
// result; tree-level failures (walk, listing, folder creation, prompt
// abort, cancellation) return a non-nil error.
func (c *Client) UploadTree(ctx context.Context, parent *Node, localRoot string, opts TreeOptions) (TreeResult, error) {
	var res TreeResult
	if parent == nil {
		return res, fmt.Errorf("%w: tree upload needs a parent folder", ErrUnresolvedNode)
	}
	if parent.Type != NodeTypeFolder {
		return res, fmt.Errorf("%w: parent %s is not a folder", ErrNotAFolder, parent.LinkID)
	}

	// 1. Walk the local tree.
	var files []treeFile
	dirs := map[string]bool{}
	err := filepath.WalkDir(localRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		rel, err := filepath.Rel(localRoot, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			dirs[rel] = true
			return nil
		}
		if !d.Type().IsRegular() {
			return nil // symlinks, sockets, etc. are skipped silently
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(rel))
		if dir == "." {
			dir = ""
		}
		files = append(files, treeFile{rel: rel, abs: path, dir: dir, name: d.Name(), size: info.Size(), mtime: info.ModTime()})
		dirs[dir] = true
		return nil
	})
	if err != nil {
		return res, fmt.Errorf("walk %s: %w", localRoot, err)
	}
	delete(dirs, "")
	var totalBytes int64
	for _, f := range files {
		totalBytes += f.size
	}

	// 2. Remote folder resolution with a listing cache. Nothing is created
	//    during conflict detection.
	known := map[string]*remoteFolder{"": {node: parent}}
	listChildren := func(rf *remoteFolder) error {
		if rf.loaded {
			return nil
		}
		kids, err := c.List(ctx, rf.node)
		if err != nil {
			return err
		}
		rf.children = kids
		rf.loaded = true
		return nil
	}
	var resolveDir func(rel string) (*remoteFolder, error)
	resolveDir = func(rel string) (*remoteFolder, error) {
		if rf, ok := known[rel]; ok {
			return rf, nil
		}
		parentRel, base := splitRel(rel)
		prf, err := resolveDir(parentRel)
		if err != nil || prf == nil {
			return nil, err
		}
		if err := listChildren(prf); err != nil {
			return nil, err
		}
		for _, k := range prf.children {
			if k.Type == NodeTypeFolder && k.Name == base {
				rf := &remoteFolder{node: k}
				known[rel] = rf
				return rf, nil
			}
		}
		return nil, nil
	}

	// 3. Conflict detection over existing remote folders.
	conflicts := map[string]*Node{} // file rel -> existing remote file
	for _, f := range files {
		rf, err := resolveDir(f.dir)
		if err != nil {
			return res, fmt.Errorf("list remote folder for %s: %w", f.dir, err)
		}
		if rf == nil {
			continue
		}
		if err := listChildren(rf); err != nil {
			return res, fmt.Errorf("list remote folder for %s: %w", f.dir, err)
		}
		for _, k := range rf.children {
			if k.Type == NodeTypeFile && k.Name == f.name {
				conflicts[f.rel] = k
				break
			}
		}
	}

	action := SkipExisting
	if len(conflicts) > 0 && opts.OnConflictPrompt != nil {
		paths := make([]string, 0, len(conflicts))
		for rel := range conflicts {
			paths = append(paths, rel)
		}
		sort.Strings(paths)
		a, err := opts.OnConflictPrompt(paths)
		if err != nil {
			return res, err
		}
		action = a
	}

	// 4. Execute: ensure folders, upload files.
	var ensureDir func(rel string) (*remoteFolder, error)
	ensureDir = func(rel string) (*remoteFolder, error) {
		rf, err := resolveDir(rel)
		if err != nil || rf != nil {
			return rf, err
		}
		parentRel, base := splitRel(rel)
		prf, err := ensureDir(parentRel)
		if err != nil {
			return nil, err
		}
		node, err := c.CreateFolder(ctx, prf.node, base)
		if err != nil {
			return nil, err
		}
		rf = &remoteFolder{node: node}
		known[rel] = rf
		if prf.loaded {
			prf.children = append(prf.children, node)
		}
		return rf, nil
	}

	var bytesDone int64
	report := func(cur string, filesDone int, fileBytes int64) {
		if opts.Progress != nil {
			opts.Progress(TreeProgress{
				CurrentFile: cur,
				FilesDone:   filesDone,
				FilesTotal:  len(files),
				BytesDone:   bytesDone + fileBytes,
				BytesTotal:  totalBytes,
			})
		}
	}

	for i, f := range files {
		if err := ctx.Err(); err != nil {
			return res, fmt.Errorf("tree upload cancelled: %w", err)
		}
		rf, err := ensureDir(f.dir)
		if err != nil {
			return res, fmt.Errorf("create remote folder for %s: %w", f.dir, err)
		}
		existing, isConflict := conflicts[f.rel]
		if isConflict && action == SkipExisting {
			res.Skipped = append(res.Skipped, f.rel)
			bytesDone += f.size
			report("", i+1, 0)
			continue
		}

		fh, err := os.Open(f.abs)
		if err != nil {
			res.Failed = append(res.Failed, f.rel)
			res.Err = append(res.Err, err)
			bytesDone += f.size
			report("", i+1, 0)
			continue
		}
		prog := func(d, tot int64) { report(f.rel, i, d) }
		transferOpts := coreTreeTransferOptions(f.mtime, prog)
		if isConflict {
			_, err = c.UploadRevision(ctx, existing, fh, transferOpts...)
		} else {
			_, err = c.Upload(ctx, rf.node, f.name, fh, transferOpts...)
		}
		_ = fh.Close()
		bytesDone += f.size
		if err != nil {
			if ctx.Err() != nil {
				return res, fmt.Errorf("tree upload cancelled: %w", ctx.Err())
			}
			res.Failed = append(res.Failed, f.rel)
			res.Err = append(res.Err, err)
			report("", i+1, 0)
			continue
		}
		res.Uploaded = append(res.Uploaded, f.rel)
		report("", i+1, 0)
	}
	return res, nil
}
