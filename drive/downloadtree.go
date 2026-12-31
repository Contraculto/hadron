package drive

import (
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// DownloadTreeOptions tunes DownloadTree.
type DownloadTreeOptions struct {
	// Overwrite replaces local files that already exist. The zero value skips
	// them, which is the safe default for a restore into a populated folder.
	Overwrite bool
	// Progress is called as the tree advances.
	Progress func(TreeProgress)
}

// DownloadTreeResult summarizes a finished DownloadTree.
type DownloadTreeResult struct {
	Downloaded []string // relative paths written
	Skipped    []string // entries not written: existing local files kept, and remote names rejected as unsafe
	Failed     []string // relative paths that errored; Err is parallel
	Err        []error
	Bytes      int64
}

// FailedAt returns the error for Failed[i].
func (r DownloadTreeResult) FailedAt(i int) error {
	if i < 0 || i >= len(r.Err) {
		return nil
	}
	return r.Err[i]
}

// DownloadTree downloads the folder rooted at root into localRoot, creating
// local directories as needed.
//
// Every file is streamed into a 0600 temporary file in its target directory
// and renamed into place only after the whole stream verified and closed, so
// an interrupted run never leaves a truncated file under the real name.
// Intermediate directories are walked segment by segment with Lstat so a
// pre-existing symlink inside localRoot is never followed. Per-file failures
// are collected; tree-level failures (listing, local setup,
// cancellation) return an error.
func (c *Client) DownloadTree(ctx context.Context, root *Node, localRoot string, opts DownloadTreeOptions) (DownloadTreeResult, error) {
	var res DownloadTreeResult
	if root == nil || root.Type != NodeTypeFolder {
		return res, fmt.Errorf("%w: root is not a folder", ErrNotAFolder)
	}
	if localRoot == "" {
		return res, fmt.Errorf("localRoot is required")
	}
	localRoot = filepath.Clean(localRoot)

	// 1. Walk the remote tree.
	type fileEntry struct {
		rel  string
		node *Node
	}
	var files []fileEntry
	var dirs []string
	var walk func(rel string, folder *Node) error
	walk = func(rel string, folder *Node) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		kids, err := c.List(ctx, folder)
		if err != nil {
			return err
		}
		for _, k := range kids {
			if k == nil {
				continue
			}
			childRel := k.Name
			if rel != "" {
				childRel = rel + "/" + k.Name
			}
			if unsafeNodeName(k.Name) {
				// A name that could escape or abuse local filesystems is never
				// walked into and never written; counted as skipped.
				res.Skipped = append(res.Skipped, childRel)
				continue
			}
			switch k.Type {
			case NodeTypeFolder:
				dirs = append(dirs, childRel)
				if err := walk(childRel, k); err != nil {
					return err
				}
			case NodeTypeFile:
				files = append(files, fileEntry{rel: childRel, node: k})
			}
		}
		return nil
	}
	if err := walk("", root); err != nil {
		return res, fmt.Errorf("walk remote tree: %w", err)
	}

	// 2. Local directories, parents first, without following symlinks.
	sort.Strings(dirs)
	if _, err := ensureSafeLocalDir(localRoot, "."); err != nil {
		return res, fmt.Errorf("prepare %s: %w", localRoot, err)
	}
	for _, d := range dirs {
		// Errors here surface per file in step 3; empty directories that
		// cannot be safely created are simply omitted.
		_, _ = ensureSafeLocalDir(localRoot, d)
	}

	// 3. Files.
	var total int64
	for _, f := range files {
		total += f.node.Size
	}
	var bytesDone int64
	report := func(current string) {
		if opts.Progress != nil {
			opts.Progress(TreeProgress{
				CurrentFile: current,
				FilesDone:   len(res.Downloaded) + len(res.Failed),
				FilesTotal:  len(files),
				BytesDone:   bytesDone,
				BytesTotal:  total,
			})
		}
	}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		report(f.rel)
		dst, err := containLocal(localRoot, f.rel)
		if err != nil {
			res.Failed = append(res.Failed, f.rel)
			res.Err = append(res.Err, err)
			continue
		}
		if _, err := os.Lstat(dst); err == nil && !opts.Overwrite {
			res.Skipped = append(res.Skipped, f.rel)
			continue
		}
		parentDir, err := ensureSafeLocalDir(localRoot, path.Dir(f.rel))
		if err != nil {
			res.Failed = append(res.Failed, f.rel)
			res.Err = append(res.Err, err)
			report(f.rel)
			continue
		}
		dst = filepath.Join(parentDir, filepath.Base(dst))
		base := bytesDone
		n, err := c.downloadToFile(ctx, f.node, dst, func(d, _ int64) {
			bytesDone = base + d
			report(f.rel)
		})
		bytesDone = base + n
		if err != nil {
			res.Failed = append(res.Failed, f.rel)
			res.Err = append(res.Err, err)
			report(f.rel)
			continue
		}
		res.Downloaded = append(res.Downloaded, f.rel)
		res.Bytes += n
		report(f.rel)
	}
	return res, nil
}

// downloadToFile streams a node into dst via a 0600 temporary file in the same
// directory and renames it into place (replacing a destination symlink itself,
// never its target), so a failure or a kill leaves no plausible-looking truncation.
func (c *Client) downloadToFile(ctx context.Context, n *Node, dst string, progress ProgressFunc) (int64, error) {
	var opts []TransferOption
	if progress != nil {
		opts = append(opts, WithProgress(progress))
	}
	rc, err := c.Download(ctx, n, opts...)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rc.Close() }()

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".hadron-*.part")
	if err != nil {
		return 0, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once the rename succeeded

	written, err := io.Copy(tmp, rc)
	if err == nil {
		err = tmp.Close()
	} else {
		_ = tmp.Close()
	}
	if err != nil {
		return written, err
	}
	// No total-size check here: n.Size is the server's count of the stored
	// (encrypted) bytes, while written is decrypted plaintext. Completeness is
	// already enforced per block by Download (ciphertext hash, MDC/AEAD tag).
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return written, err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return written, err
	}
	return written, nil
}

var unsafeReservedDeviceNames = func() map[string]bool {
	m := map[string]bool{"CON": true, "PRN": true, "AUX": true, "NUL": true}
	for i := 1; i <= 9; i++ {
		m[fmt.Sprintf("COM%d", i)] = true
		m[fmt.Sprintf("LPT%d", i)] = true
	}
	return m
}()

// unsafeNodeName reports whether a server-supplied segment must never become a
// local path component on supported platforms: dot segments, path separators,
// backslashes, NTFS colons/ADS or drive letters, control characters, trailing
// dots or spaces, or Windows reserved device basenames (CON, NUL, COM1, LPT1...).
// Leading dots (e.g. ".hidden") are allowed.
func unsafeNodeName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return true
	}
	if strings.ContainsAny(name, `/\:`) {
		return true
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return true
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	base := name
	if idx := strings.IndexByte(base, '.'); idx >= 0 {
		base = base[:idx]
	}
	return unsafeReservedDeviceNames[strings.ToUpper(base)]
}

// ensureSafeLocalDir walks segment by segment from clean root to root/relDir,
// rejecting symlinks and non-directories and creating missing directories with
// os.Mkdir(0o755) one component at a time (never MkdirAll across segments).
func ensureSafeLocalDir(root, relDir string) (string, error) {
	root = filepath.Clean(root)
	if err := os.MkdirAll(root, 0o755); err != nil {
		return "", err
	}
	fi, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return "", fmt.Errorf("download root %s is not a real directory", root)
	}
	cur := root
	cleanRel := filepath.Clean(filepath.FromSlash(relDir))
	if cleanRel == "." || cleanRel == string(filepath.Separator) {
		return cur, nil
	}
	if filepath.IsAbs(cleanRel) || cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("directory %q escapes the download folder", relDir)
	}
	for _, seg := range strings.Split(cleanRel, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		fi, lerr := os.Lstat(cur)
		if os.IsNotExist(lerr) {
			if merr := os.Mkdir(cur, 0o755); merr != nil && !os.IsExist(merr) {
				return "", merr
			}
			fi, lerr = os.Lstat(cur)
		}
		if lerr != nil {
			return "", lerr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to traverse symlink in download directory: %s", cur)
		}
		if !fi.IsDir() {
			return "", fmt.Errorf("path component is not a directory: %s", cur)
		}
	}
	return cur, nil
}

// containLocal joins rel to root and verifies the result stays inside root.
// The walk already rejects unsafe names, so a failure here is defense in
// depth — the same containment rule the backup engine applies (the tiny helper
// is deliberately duplicated rather than shared across the two packages).
func containLocal(root, rel string) (string, error) {
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q escapes the download folder", rel)
	}
	p := filepath.Join(root, filepath.FromSlash(rel))
	r, err := filepath.Rel(root, p)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes the download folder", rel)
	}
	return p, nil
}
