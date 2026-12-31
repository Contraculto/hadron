// Package backup syncs a local directory tree with a Proton Drive folder.
//
// Two modes share one engine and one index:
//
//   - ModeMirrorUp (default) is a one-way, local-authoritative mirror: local
//     files are the source of truth, remote edits are reported as conflicts,
//     and remote nodes the engine has no record of are never deleted.
//   - ModeTwoWay also brings remote changes down: new files, new revisions,
//     renames and moves, and (opt-in) deletions, with conflict copies instead
//     of silent overwrites.
//
// A JSON index records what both sides looked like after the last successful
// sync, so runs after the first only transfer what changed.
//
// # Conflicts, deletion guards and remote renames
//
// In ModeTwoWay with KeepBoth (default), a conflict settles in one run: the
// local file stays at the base path and uploads as a revision, while the
// prior remote version downloads to a collision-free conflict path and
// uploads once as a new remote file. Both paths are indexed. The base
// revision uploads only after the conflict copy downloaded cleanly locally;
// if the copy's upload fails, the complete local copy stays on disk and is
// uploaded as an ordinary new file on the next run.
// Conflict.Resolved marks entries the chosen policy handled in that run;
// entries with Resolved=false (for example file/folder collisions) still need
// caller review.
//
// When DeleteRemote or DeleteLocal is enabled, a plan deleting more than
// MaxDeleteRatio (default 0.5) of tracked index files fails with
// ErrMassDeletion (errors.As finds *MassDeletionError) before any mutation.
// Set AllowMassDeletion to override after user confirmation, or raise
// MaxDeleteRatio. AllowEmptyScan does not bypass this ratio guard, and the
// ratio guard does not bypass ErrEmptyScan.
//
// Engine.Plan returns the plan without writing and Plan.Summary summarizes
// its counts. Local renames propagate to remote Move and Rename only when
// Remote implements those optional methods and a single removed/added pair
// shares size and mtime with an unchanged remote node. Ambiguous matches or
// Move/Rename failures never trash the old remote path.
//
// The engine performs no I/O of its own beyond the local tree and the index:
// every Drive operation goes through the Remote interface, which *drive.Client
// satisfies.
//
// # Traversal load and scheduling
//
// Every Engine.Run starts with a full recursive remote listing of Options.Root,
// and runs a second full listing after a run that mutated the remote tree
// (folder creations, uploads, revisions, or remote trashing) to refresh stored
// metadata. The engine does not poll Drive volume events and keeps no remote
// event cursor. Under Proton Drive's third-party operational rules, callers
// must not run Engine.Run on short timers over unchanged trees (for example
// every 5 minutes while idle). Trigger runs from local filesystem change
// notifications (fsnotify) and from Drive volume event updates via
// drive.Client.Sync, and reserve periodic full reconciliations for sparse
// intervals such as once an hour or longer. Official SDK volume-event polling
// runs every 30s in the foreground and every 10 minutes in the background;
// those event polls hit only event endpoints, never recursive folder listings.
// When a local watcher cannot run (fsnotify watch limits or a network mount),
// schedule fallback runs no more frequently than needed and document the
// interval to users: for example every 15–30 minutes for active folders, or
// hourly for mostly idle trees.
package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Contraculto/hadron/api"
	"github.com/Contraculto/hadron/drive"
)

// Progress phases reported through Options.Progress.
const (
	PhaseScanning = "scanning"
	PhaseListing  = "listing"
	PhaseRunning  = "running"
	PhaseDone     = "done"
)

// flushEvery is the minimum number of completed items between index
// checkpoints; flushInterval keeps a long run with a large index from
// rewriting the whole JSON file every few dozen files. A crash costs at most
// a few seconds of re-transfers; the final save is unconditional.
const (
	flushEvery    = 25
	flushInterval = 10 * time.Second
)

// ErrEmptyScan is returned when a run's local scan finds no files while the
// filtered index still records files (or no entries at all while the index is
// non-empty). An empty or directory-only scan over a populated index is the
// signature of a vanished local tree — an unmounted drive leaves an empty
// mountpoint or leftover empty folders behind — and planning from it would
// mass-delete or forget the entire remote backup. Set Options.AllowEmptyScan
// to override.
var ErrEmptyScan = errors.New("backup: local scan is empty but the index is not")

// ErrMassDeletion is matched (via errors.Is) when a plan exceeds the
// configured deletion-fraction guard. The returned error also unwraps to or
// is a *MassDeletionError (reachable via errors.As) with the counts and ratio.
var ErrMassDeletion = errors.New("backup: planned deletions exceed safety threshold")

// DefaultMaxDeleteRatio is the default fraction of tracked files that a run
// may delete locally or remotely before MaxDeleteRatio blocks it.
const DefaultMaxDeleteRatio = 0.5

// MassDeletionError reports one blocked deletion batch.
type MassDeletionError struct {
	Scope     string  // "remote" (DeleteRemote) or "local" (DeleteLocal)
	Deletions int     // planned deletions in this batch
	Tracked   int     // tracked files in the filtered index
	Ratio     float64 // Deletions / Tracked
	MaxRatio  float64 // threshold that was exceeded
}

func (e *MassDeletionError) Error() string {
	return fmt.Sprintf("%s: %s scope would delete %d of %d tracked files (%.2f > max %.2f); set AllowMassDeletion or raise MaxDeleteRatio to proceed",
		ErrMassDeletion, e.Scope, e.Deletions, e.Tracked, e.Ratio, e.MaxRatio)
}

// Unwrap allows errors.Is(err, ErrMassDeletion).
func (e *MassDeletionError) Unwrap() error { return ErrMassDeletion }

// Remote is the subset of *drive.Client the engine uses.
type Remote interface {
	List(ctx context.Context, parent *drive.Node) ([]*drive.Node, error)
	CreateFolder(ctx context.Context, parent *drive.Node, name string) (*drive.Node, error)
	Upload(ctx context.Context, parent *drive.Node, name string, r io.Reader, opts ...drive.TransferOption) (*drive.Node, error)
	UploadRevision(ctx context.Context, f *drive.Node, r io.Reader, opts ...drive.TransferOption) (*drive.Node, error)
	Download(ctx context.Context, f *drive.Node, opts ...drive.TransferOption) (io.ReadCloser, error)
	Trash(ctx context.Context, n *drive.Node) error
}

// Options configures an Engine. LocalRoot and Root are required.
type Options struct {
	// LocalRoot is the local directory to sync.
	LocalRoot string
	// Root is the remote folder to sync with.
	Root *drive.Node
	// StatePath is where the index is persisted. Empty keeps it in memory,
	// which makes every run a first run.
	StatePath string
	// Mode selects the direction. The zero value is ModeMirrorUp.
	Mode Mode
	// Policy resolves conflicts. The zero value is LocalWins; ModeTwoWay
	// defaults to KeepBoth when Policy is left at its zero value.
	Policy Policy
	// Force overrides Policy for individual paths, one run only: the answer a
	// user gave to a conflict ("keep local" / "keep remote"). The caller owns
	// the map and is expected to drop it after the run.
	Force map[string]Policy
	// DeleteRemote trashes remote files whose local counterpart was deleted.
	DeleteRemote bool
	// DeleteLocal removes local files whose remote counterpart was deleted.
	DeleteLocal bool
	// AllowEmptyScan lets a run proceed when the local scan finds no files (or
	// no entries) while the filtered index still records files. The default
	// refuses with ErrEmptyScan: a missing or directory-only tree over a
	// populated index almost always means the local tree vanished (an
	// unmounted drive, a wrong path). Partial deletions are unaffected.
	AllowEmptyScan bool
	// MaxDeleteRatio caps the fraction of tracked files (in the filtered index)
	// that one plan may delete via DeleteRemote or DeleteLocal. The zero value
	// uses DefaultMaxDeleteRatio (0.5). A value >= 1 or negative disables it.
	// When exceeded, Plan and Run return an error matching ErrMassDeletion
	// before performing any mutation.
	MaxDeleteRatio float64
	// AllowMassDeletion bypasses the MaxDeleteRatio guard for explicit,
	// user-confirmed bulk deletions. ErrEmptyScan still applies unless
	// AllowEmptyScan is also set.
	AllowMassDeletion bool
	// AllowMountChange rebinds the index to LocalRoot's current filesystem
	// UUID and type instead of failing with ErrMountMismatch. Default false:
	// once an index records mount_id, a different mount holds the run.
	AllowMountChange bool
	// Include, when non-empty, restricts the sync to the matching paths (and
	// their subtrees). Everything else is left alone on both sides — the
	// "selective sync" of a Drive larger than the local disk.
	Include []string
	// Exclude holds glob patterns for paths that must not be synced (see
	// exclude.go). Excluded paths are pruned from the scan and dropped from the
	// index; their remote copies are never deleted because of an exclusion.
	Exclude []string
	// Progress, when set, receives run progress.
	Progress func(Progress)
	// Preflight, when set, is called once per run with the planned upload and
	// revision bytes, before anything is written. Returning an error aborts the
	// run with no changes — the app uses it to refuse a run that cannot fit in
	// the remaining quota instead of failing halfway through.
	Preflight func(need int64) error
	// Log, when set, receives non-fatal diagnostics (e.g. a corrupt index).
	Log func(string)
	// ParallelFiles is how many files the upload phases transfer at once.
	// Values <= 1 keep the default one-file-at-a-time behaviour. Small files
	// spend most of their time in sequential API round trips, so overlapping
	// a few of them is the main small-file speedup. Each concurrent file also
	// buffers encrypted blocks in memory up to 32 MiB before spooling to disk
	// (SpoolDir or system temp), and a *drive.Client caps total concurrent
	// block transfers across all files at 6 by default (drive.WithBlockConcurrency).
	// Keep ParallelFiles modest (4–8): higher file parallelism adds memory
	// pressure without exceeding the client's block transfer cap.
	ParallelFiles int
	// SpoolDir is the directory for encrypted upload spool files above 32 MiB.
	// Empty uses the system temp directory.
	SpoolDir string
}

// Progress is one progress report.
type Progress struct {
	Phase      string
	Current    string // relative path being processed
	Done       int    // completed operations
	Total      int    // planned operations
	BytesDone  int64
	BytesTotal int64
}

// Failure is one path the run could not process.
type Failure struct {
	Rel string
	Err error
}

// Result summarizes a finished run.
type Result struct {
	Folders      int
	LocalFolders int
	Uploaded     int
	Revised      int
	Downloaded   int
	Moved        int
	Deleted      int
	DeletedLocal int
	Unchanged    int
	Bytes        int64
	Conflicts    []Conflict
	Failed       []Failure
}

// Pending reports how many mutating operations the run performed.
func (r Result) Pending() int {
	return r.Folders + r.LocalFolders + r.Uploaded + r.Revised +
		r.Downloaded + r.Moved + r.Deleted + r.DeletedLocal
}

// Engine syncs one local directory with one Drive folder. It is safe for
// concurrent use; runs are serialized.
type Engine struct {
	remote Remote
	opts   Options
	idx    *Index
	mu     sync.Mutex
	// lastDropped holds index entries removed by exclude patterns during the
	// last plan; Run forgets them once the plan is applied.
	lastDropped []string
}

// New validates the options and loads the index.
func New(remote Remote, opts Options) (*Engine, error) {
	if remote == nil {
		return nil, errors.New("backup: nil remote")
	}
	if opts.LocalRoot == "" {
		return nil, errors.New("backup: LocalRoot is required")
	}
	if opts.Root == nil {
		return nil, errors.New("backup: Root is required")
	}
	if opts.Root.Type != drive.NodeTypeFolder {
		return nil, fmt.Errorf("backup: root %s is not a folder", opts.Root.LinkID)
	}
	if opts.Mode == ModeTwoWay && opts.Policy == LocalWins {
		// KeepBoth is the safe default when the caller did not choose.
		opts.Policy = KeepBoth
	}
	if abs, err := filepath.Abs(opts.LocalRoot); err == nil {
		opts.LocalRoot = abs
	}
	if resolved, err := filepath.EvalSymlinks(opts.LocalRoot); err == nil {
		opts.LocalRoot = resolved
	}
	idx, err := LoadIndex(opts.StatePath)
	if err != nil {
		if opts.Log != nil {
			opts.Log(err.Error() + " (starting from an empty index)")
		}
		// LoadIndex returns an empty, usable index alongside the error.
		idx = &Index{Entries: map[string]Entry{}, path: opts.StatePath}
	}
	return &Engine{remote: remote, opts: opts, idx: idx}, nil
}

// Options returns the engine's effective options.
func (e *Engine) Options() Options { return e.opts }

// Index returns a copy of the current index entries.
func (e *Engine) Index() map[string]Entry {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.idx.Snapshot()
}

// Plan scans both sides and returns the operations a run would perform,
// without performing any of them.
func (e *Engine) Plan(ctx context.Context) (Plan, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	plan, _, err := e.plan(ctx)
	return plan, err
}

// plan scans, lists, and diffs. It returns the plan plus the remote listing it
// was built from, so Run can reuse it instead of listing twice.
func (e *Engine) plan(ctx context.Context) (Plan, map[string]*drive.Node, error) {
	if err := ctx.Err(); err != nil {
		return Plan{}, nil, err
	}
	if err := e.checkMount(); err != nil {
		return Plan{}, nil, err
	}
	e.report(Progress{Phase: PhaseScanning})
	filter := e.newFilter()
	local, err := scanLocal(e.opts.LocalRoot, filter)
	if err != nil {
		return Plan{}, nil, err
	}
	// Excluded paths are dropped from the planning view of the index, so a
	// pattern can never look like a local deletion and trash the remote copy.
	entries := make(map[string]Entry, len(e.idx.Entries))
	var dropped []string
	for rel, ent := range e.idx.Entries {
		if filter.skip(rel, ent.Kind == KindDir) {
			dropped = append(dropped, rel)
			continue
		}
		entries[rel] = ent
	}
	view := &Index{Entries: entries}
	// Refuse to plan from an empty or directory-only scan over a populated
	// index: every indexed file would look locally deleted, and with
	// DeleteRemote the run would trash the entire remote backup. The
	// comparison uses the filtered view on both sides, so an exclude-everything
	// filter — which drops the same paths from the index — is a legitimate
	// empty run, not a vanished tree.
	if !e.opts.AllowEmptyScan {
		if len(local) == 0 && len(view.Entries) > 0 {
			return Plan{}, nil, fmt.Errorf("%w (scanned 0, index has %d entries)", ErrEmptyScan, len(view.Entries))
		}
		scannedFiles, indexedFiles := 0, 0
		for _, l := range local {
			if !l.Dir {
				scannedFiles++
			}
		}
		for _, ent := range view.Entries {
			if ent.Kind != KindDir {
				indexedFiles++
			}
		}
		if scannedFiles == 0 && indexedFiles > 0 {
			return Plan{}, nil, fmt.Errorf("%w (scanned 0 files, only directories; index has %d files)", ErrEmptyScan, indexedFiles)
		}
	}
	// Local paths with names the remote walk refuses to list are pruned like
	// exclusions: never uploaded (their remote nodes would be invisible, which
	// would look like a remote deletion), never planned against. The planner
	// forgets their index entries rather than deleting anything for them.
	if kept, skipped := splitUnsafeLocal(local); len(skipped) > 0 {
		local = kept
		if e.opts.Log != nil {
			for _, l := range skipped {
				e.opts.Log(fmt.Sprintf("skipping local path with unsafe name %q", l.Rel))
			}
		}
	}
	e.report(Progress{Phase: PhaseListing})
	remote, skippedIDs, err := e.listRemote(ctx, filter)
	if err != nil {
		return Plan{}, nil, fmt.Errorf("list remote: %w", err)
	}
	plan := buildPlan(local, remote, view, planOptions{
		mode:             e.opts.Mode,
		policy:           e.opts.Policy,
		deleteRemote:     e.opts.DeleteRemote,
		deleteLocal:      e.opts.DeleteLocal,
		force:            e.opts.Force,
		skippedRemoteIDs: skippedIDs,
		moveRemote:       supportsRemoteMove(e.remote),
		renameRemote:     supportsRemoteRename(e.remote),
	})
	if err := e.checkMassDeletion(plan, view); err != nil {
		return Plan{}, nil, err
	}
	e.lastDropped = dropped
	return plan, remote, nil
}

// maxDeleteRatio resolves the effective deletion-fraction threshold.
func (e *Engine) maxDeleteRatio() float64 {
	if e.opts.MaxDeleteRatio == 0 {
		return DefaultMaxDeleteRatio
	}
	return e.opts.MaxDeleteRatio
}

// checkMassDeletion enforces MaxDeleteRatio on planned remote and local file
// deletions before any mutation runs. ErrEmptyScan was already checked on the
// scan side; this guard also covers non-empty scans that delete most files.
func (e *Engine) checkMassDeletion(plan Plan, view *Index) error {
	if e.opts.AllowMassDeletion {
		return nil
	}
	maxRatio := e.maxDeleteRatio()
	if maxRatio >= 1 || maxRatio <= 0 {
		return nil
	}
	tracked := 0
	for _, ent := range view.Entries {
		if ent.Kind != KindDir {
			tracked++
		}
	}
	if tracked == 0 {
		return nil
	}
	var errs []error
	if e.opts.DeleteRemote && len(plan.Deletes) > 0 {
		ratio := float64(len(plan.Deletes)) / float64(tracked)
		if ratio > maxRatio {
			errs = append(errs, &MassDeletionError{
				Scope: "remote", Deletions: len(plan.Deletes), Tracked: tracked,
				Ratio: ratio, MaxRatio: maxRatio,
			})
		}
	}
	if e.opts.DeleteLocal && len(plan.LocalDeletes) > 0 {
		ratio := float64(len(plan.LocalDeletes)) / float64(tracked)
		if ratio > maxRatio {
			errs = append(errs, &MassDeletionError{
				Scope: "local", Deletions: len(plan.LocalDeletes), Tracked: tracked,
				Ratio: ratio, MaxRatio: maxRatio,
			})
		}
	}
	return errors.Join(errs...)
}

// remoteNodeMover is the signature of (*drive.Client).Move. Remote mocks or
// wrappers that already expose Move satisfy it without joining Remote.
type remoteNodeMover interface {
	Move(ctx context.Context, n, newParent *drive.Node) (*drive.Node, error)
}

// remoteBatchMover is an alternative batch-shaped optional Move interface.
type remoteBatchMover interface {
	Move(ctx context.Context, nodes []*drive.Node, target *drive.Node) error
}

func supportsRemoteMove(r Remote) bool {
	if _, ok := r.(remoteNodeMover); ok {
		return true
	}
	_, ok := r.(remoteBatchMover)
	return ok
}

// remoteNodeRenamer matches (*drive.Client).Rename as an optional capability.
type remoteNodeRenamer interface {
	Rename(ctx context.Context, n *drive.Node, newName string) (*drive.Node, error)
}

func supportsRemoteRename(r Remote) bool {
	_, ok := r.(remoteNodeRenamer)
	return ok
}

func callRemoteMove(ctx context.Context, r Remote, n, target *drive.Node) (*drive.Node, error) {
	if m, ok := r.(remoteNodeMover); ok {
		return m.Move(ctx, n, target)
	}
	if m, ok := r.(remoteBatchMover); ok {
		if err := m.Move(ctx, []*drive.Node{n}, target); err != nil {
			return nil, err
		}
		cp := *n
		cp.ParentLinkID = target.LinkID
		return &cp, nil
	}
	return nil, errors.New("backup: remote does not support Move")
}

// newFilter builds the path filter shared by planning and metadata refresh,
// including internal artifacts and the index file when stored inside LocalRoot.
func (e *Engine) newFilter() pathFilter {
	f := newPathFilter(e.opts.Include, e.opts.Exclude)
	if e.opts.StatePath != "" {
		if absState, err := filepath.Abs(e.opts.StatePath); err == nil {
			if resolved, err := filepath.EvalSymlinks(absState); err == nil {
				absState = resolved
			} else if resolvedDir, err := filepath.EvalSymlinks(filepath.Dir(absState)); err == nil {
				absState = filepath.Join(resolvedDir, filepath.Base(absState))
			}
			if rel, err := filepath.Rel(e.opts.LocalRoot, absState); err == nil &&
				rel != "." && !strings.HasPrefix(rel, "..") && !filepath.IsAbs(rel) {
				f.exact = map[string]bool{filepath.ToSlash(rel): true}
			}
		}
	}
	return f
}

// maxDepth bounds remote traversal. Real Drive trees are far shallower; the
// limit turns a malformed (cyclic) listing into an error instead of a hang.
const maxDepth = 256

// listRemote returns every active node under the sync root, keyed by
// slash-separated relative path, plus the link IDs it could not list because
// their name — or an ancestor's — is unsafe. Unsafe names (see
// unsafeRemoteName) are skipped and logged: they are never planned against,
// but their IDs are reported so that "absent from the listing" is never
// mistaken for "deleted".
func (e *Engine) listRemote(ctx context.Context, filter pathFilter) (map[string]*drive.Node, map[string]bool, error) {
	out := map[string]*drive.Node{}
	skipped := map[string]bool{}
	walkCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var mu sync.Mutex
	var logs []string
	var firstErr error
	var once sync.Once
	fail := func(err error) {
		once.Do(func() {
			firstErr = err
			cancel()
		})
	}

	// A Drive tree needs one List call per folder. Sequential listing paid the
	// full API round trip (~0.3s) for every folder on every run; a bounded pool
	// overlaps them under the API client's own concurrency limit.
	const listWorkers = 8
	sem := make(chan struct{}, listWorkers)
	var wg sync.WaitGroup

	var walk func(parent *drive.Node, prefix string, depth int, underSkipped bool)
	walk = func(parent *drive.Node, prefix string, depth int, underSkipped bool) {
		defer wg.Done()
		if err := walkCtx.Err(); err != nil {
			fail(err)
			return
		}
		if depth > maxDepth {
			fail(fmt.Errorf("remote tree deeper than %d levels at %q", maxDepth, prefix))
			return
		}
		select {
		case sem <- struct{}{}:
		case <-walkCtx.Done():
			fail(walkCtx.Err())
			return
		}
		kids, err := e.remote.List(walkCtx, parent)
		<-sem
		if err != nil {
			fail(err)
			return
		}
		var children []struct {
			node *drive.Node
			rel  string
			skip bool
		}
		mu.Lock()
		for _, k := range kids {
			if k == nil {
				continue
			}
			rel := k.Name
			if prefix != "" {
				rel = prefix + "/" + k.Name
			}
			if !underSkipped && filter.skip(rel, k.Type == drive.NodeTypeFolder) {
				// Excluded or outside Include: invisible on both sides, and its
				// subtree is never listed or walked.
				continue
			}
			if underSkipped || unsafeRemoteName(k.Name) {
				skipped[k.LinkID] = true
				if !underSkipped {
					logs = append(logs, fmt.Sprintf("skipping remote node %s with unsafe name %q", k.LinkID, k.Name))
				}
				// A skipped folder's whole subtree is unlistable: collect its
				// IDs too, so a file inside it is not mistaken for deleted.
				if k.Type == drive.NodeTypeFolder {
					children = append(children, struct {
						node *drive.Node
						rel  string
						skip bool
					}{k, prefix, true})
				}
				continue
			}
			out[rel] = k
			if k.Type == drive.NodeTypeFolder {
				children = append(children, struct {
					node *drive.Node
					rel  string
					skip bool
				}{k, rel, false})
			}
		}
		mu.Unlock()
		for _, ch := range children {
			if walkCtx.Err() != nil {
				return
			}
			wg.Add(1)
			go walk(ch.node, ch.rel, depth+1, ch.skip)
		}
	}

	wg.Add(1)
	go walk(e.opts.Root, "", 0, false)
	wg.Wait()
	if firstErr != nil {
		return nil, nil, firstErr
	}
	if e.opts.Log != nil {
		for _, line := range logs {
			e.opts.Log(line)
		}
	}
	return out, skipped, nil
}

// unsafeRemoteName reports whether a single file or folder name is unsafe for
// cross-platform local paths and for relative-path containment: empty names,
// dot segments, path separators, colons (NTFS streams), control characters,
// trailing dots or spaces (Windows strips them, creating a different local
// name), and Windows reserved device basenames such as NUL.txt. Names like
// .gitignore or a..b are allowed.
func unsafeRemoteName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return true
	}
	if strings.ContainsAny(name, `\/:`) {
		return true
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return true
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return true
		}
	}
	device := name
	if i := strings.IndexByte(device, '.'); i >= 0 {
		device = device[:i]
	}
	switch strings.ToUpper(device) {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(device) == 4 {
		upper := strings.ToUpper(device)
		if (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) &&
			upper[3] >= '1' && upper[3] <= '9' {
			return true
		}
	}
	return false
}

// unsafeRelPath reports whether rel is empty, absolute, or has any segment
// rejected by unsafeRemoteName. The engine must never upload such a path: its
// remote node would be invisible to the next listing, which would look like a
// remote deletion.
func unsafeRelPath(rel string) bool {
	if rel == "" || strings.HasPrefix(rel, "/") || strings.HasSuffix(rel, "/") {
		return true
	}
	for _, seg := range strings.Split(rel, "/") {
		if unsafeRemoteName(seg) {
			return true
		}
	}
	return false
}

// splitUnsafeLocal partitions scan entries into paths the remote walk can
// list and paths it would refuse.
func splitUnsafeLocal(local []localEntry) (kept, skipped []localEntry) {
	for _, l := range local {
		if unsafeRelPath(l.Rel) {
			skipped = append(skipped, l)
		} else {
			kept = append(kept, l)
		}
	}
	return kept, skipped
}

// Run plans and executes one sync, then saves the index.
//
// Every Run performs a full recursive remote listing of Options.Root, plus a
// second full listing after remote mutations (folder creations, uploads,
// revisions, or remote trashing) to refresh stored metadata. Run does not poll
// Drive volume events and keeps no remote event cursor. Under Proton Drive's
// third-party operational rules, callers must not invoke Run in tight loops or
// on short idle timers such as every 5 minutes: trigger it from local
// filesystem notifications (fsnotify) and Drive volume event updates
// (drive.Client.Sync), and reserve periodic full reconciliations for sparse
// intervals such as hourly or longer. Official SDK volume event polling runs
// every 30s in the foreground and every 10 minutes in the background and hits
// only event endpoints, so it can run more often than full tree listings. When
// a local watcher is unavailable (fsnotify limits, network mounts), schedule
// fallback runs no more frequently than needed, document the chosen interval
// (for example 15–30 minutes for active trees or hourly when mostly idle), and
// avoid retrying unchanged trees on short timers.
//
// Options.ParallelFiles bounds how many files upload concurrently; encrypted
// block transfers are also bounded client-wide by drive.Client (default 6
// concurrent block transfers, configurable with drive.WithBlockConcurrency).
func (e *Engine) Run(ctx context.Context) (Result, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	plan, remote, err := e.plan(ctx)
	if err != nil {
		return Result{}, err
	}

	res := Result{Conflicts: plan.Conflicts, Unchanged: plan.Unchanged}

	// Preflight runs before the index is touched or anything is written: a run
	// that cannot fit in the account's quota must leave both sides exactly as
	// they were.
	var bytesTotal int64
	for _, it := range plan.Uploads {
		bytesTotal += it.Size
	}
	for _, it := range plan.Revisions {
		bytesTotal += it.Size
	}
	if e.opts.Preflight != nil && bytesTotal > 0 {
		if err := e.opts.Preflight(bytesTotal); err != nil {
			return res, err
		}
	}

	for rel, ent := range plan.adopt {
		e.idx.Set(rel, ent)
	}
	for _, rel := range plan.forget {
		e.idx.Delete(rel)
	}
	if e.opts.Log != nil {
		for _, rel := range plan.unsafeSkipped {
			e.opts.Log(fmt.Sprintf("forgetting index entry with unsafe name %q", rel))
		}
	}
	for _, rel := range e.lastDropped {
		e.idx.Delete(rel)
	}
	e.lastDropped = nil

	// Folder nodes by relative path: from the listing, plus anything created
	// during the run. "" is the sync root.
	dirs := map[string]*drive.Node{"": e.opts.Root}
	for rel, n := range remote {
		if n.Type == drive.NodeTypeFolder {
			dirs[rel] = n
		}
	}

	total := plan.Pending()
	done, bytesDone := 0, int64(0)
	lastFlush := time.Now()
	var progMu sync.Mutex

	// emitLocked sends a progress snapshot; callers hold progMu.
	emitLocked := func(current string) {
		e.report(Progress{
			Phase: PhaseRunning, Current: current,
			Done: done, Total: total,
			BytesDone: bytesDone, BytesTotal: bytesTotal,
		})
	}
	report := func(current string) {
		progMu.Lock()
		emitLocked(current)
		progMu.Unlock()
	}
	advance := func() {
		progMu.Lock()
		done++
		d := done
		progMu.Unlock()
		if d%flushEvery == 0 && time.Since(lastFlush) >= flushInterval {
			e.saveIndexQuietly()
			lastFlush = time.Now()
		}
	}
	// fail records a per-path failure and reports whether the run continues.
	fail := func(rel string, err error) bool {
		if fatal := e.fatalErr(ctx, err); fatal != nil {
			return false
		}
		res.Failed = append(res.Failed, Failure{Rel: rel, Err: err})
		return true
	}

	// 1. Local folders first: downloads need their parents to exist.
	for _, it := range plan.LocalFolders {
		if err := ctx.Err(); err != nil {
			return res, e.abort(err)
		}
		report(it.Rel)
		if err := e.ensureLocalDir(it.Rel); err != nil {
			if !fail(it.Rel, err) {
				return res, e.abort(err)
			}
			advance()
			continue
		}
		if it.Remote != nil {
			e.idx.Set(it.Rel, Entry{
				Kind: KindDir, LinkID: it.Remote.LinkID,
				RemoteName: it.Remote.Name, ParentID: it.Remote.ParentLinkID,
			})
		}
		res.LocalFolders++
		advance()
	}

	// 2. Remote folders.
	for _, it := range plan.Folders {
		if err := ctx.Err(); err != nil {
			return res, e.abort(err)
		}
		report(it.Rel)
		parentRel, name := splitRel(it.Rel)
		parent := dirs[parentRel]
		if parent == nil {
			fail(it.Rel, fmt.Errorf("parent folder %q was not created", parentRel))
			advance()
			continue
		}
		node, err := e.remote.CreateFolder(ctx, parent, name)
		if err != nil {
			if !fail(it.Rel, err) {
				return res, e.abort(err)
			}
			advance()
			continue
		}
		dirs[it.Rel] = node
		e.idx.Set(it.Rel, Entry{Kind: KindDir, LinkID: node.LinkID, RemoteName: name, ParentID: parent.LinkID})
		res.Folders++
		advance()
	}

	// 3. Local moves follow remote renames; they run before downloads so a
	//    vacated path is free for the incoming content.
	for _, mv := range plan.LocalMoves {
		if err := ctx.Err(); err != nil {
			return res, e.abort(err)
		}
		report(mv.To)
		to, err := e.localPath(mv.To)
		if err != nil {
			if !fail(mv.To, err) {
				return res, e.abort(err)
			}
			advance()
			continue
		}
		from, err := e.localPath(mv.From)
		if err != nil {
			if !fail(mv.From, err) {
				return res, e.abort(err)
			}
			advance()
			continue
		}
		toDir, _ := splitRel(mv.To)
		if err := e.ensureLocalDir(toDir); err != nil {
			if !fail(mv.To, err) {
				return res, e.abort(err)
			}
			advance()
			continue
		}
		if _, statErr := os.Stat(to); statErr == nil {
			if !fail(mv.To, fmt.Errorf("target %s already exists", mv.To)) {
				return res, e.abort(context.Canceled)
			}
			advance()
			continue
		}
		if err := os.Rename(from, to); err != nil {
			if !fail(mv.From, err) {
				return res, e.abort(err)
			}
			advance()
			continue
		}
		e.idx.Delete(mv.From)
		if mv.Node != nil {
			// Record the local size/mtime from the scan, not the remote stored
			// size: using Node.Size here made the next run think the moved file
			// had changed locally and upload a duplicate revision.
			e.idx.Set(mv.To, entryForNode(mv.Node, mv.Size, mv.ModTime))
		}
		res.Moved++
		advance()
	}

	// 3b. Unambiguous local renames move/rename the existing remote node
	//     (optional capabilities, never trash the source on failure).
	remoteMutated := res.Folders > 0
	for _, rm := range plan.RemoteMoves {
		if err := ctx.Err(); err != nil {
			return res, e.abort(err)
		}
		report(rm.To)
		fromDir, _ := splitRel(rm.From)
		toDir, toBase := splitRel(rm.To)
		cur := rm.Node
		stepOK := true
		if toDir != fromDir {
			parent := dirs[toDir]
			if parent == nil {
				if !fail(rm.From, fmt.Errorf("remote parent folder %q was not found", toDir)) {
					return res, e.abort(context.Canceled)
				}
				advance()
				continue
			}
			node, err := callRemoteMove(ctx, e.remote, cur, parent)
			if err != nil || node == nil {
				if err == nil {
					err = errors.New("remote Move returned a nil node")
				}
				if !fail(rm.From, err) {
					return res, e.abort(err)
				}
				advance()
				stepOK = false
			} else {
				cur = node
				remoteMutated = true
			}
		}
		if stepOK && cur.Name != toBase {
			renamer, ok := e.remote.(remoteNodeRenamer)
			if !ok {
				if !fail(rm.From, errors.New("remote does not support Rename")) {
					return res, e.abort(context.Canceled)
				}
				advance()
				continue
			}
			node, err := renamer.Rename(ctx, cur, toBase)
			if err != nil || node == nil {
				if err == nil {
					err = errors.New("remote Rename returned a nil node")
				}
				if !fail(rm.From, err) {
					return res, e.abort(err)
				}
				advance()
				continue
			}
			cur = node
			remoteMutated = true
		}
		if !stepOK {
			continue
		}
		e.idx.Delete(rm.From)
		e.idx.Set(rm.To, entryForNode(cur, rm.Size, rm.ModTime))
		res.Moved++
		advance()
	}

	// 4. Downloads (two-way only). Conflict copies are downloaded to their
	//    conflict path without adopting the source node's index identity;
	//    their size/mtime are recorded for the matching upload below.
	copyMeta := map[string]struct{ size, modTime int64 }{}
	for i := range plan.Downloads {
		it := &plan.Downloads[i]
		if err := ctx.Err(); err != nil {
			return res, e.abort(err)
		}
		report(it.Rel)
		if it.Remote == nil {
			advance()
			continue
		}
		if it.Copy {
			// Never overwrite a file that appeared on disk since the scan
			// (including symlinks or non-regular files skipped by scanLocal).
			oldCopy := it.Rel
			candidate, err := e.freeConflictCopyPath(it.Rel, &plan)
			if err != nil {
				if !fail(oldCopy, err) {
					return res, e.abort(err)
				}
				advance()
				continue
			}
			if candidate != oldCopy {
				it.Rel = candidate
				for u := range plan.Uploads {
					if plan.Uploads[u].Copy && plan.Uploads[u].Rel == oldCopy {
						plan.Uploads[u].Rel = candidate
					}
				}
				for rv := range plan.Revisions {
					if plan.Revisions[rv].dependsOnCopy == oldCopy {
						plan.Revisions[rv].dependsOnCopy = candidate
					}
				}
				for ci := range plan.Conflicts {
					if plan.Conflicts[ci].Copy == oldCopy {
						plan.Conflicts[ci].Copy = candidate
						if ci < len(res.Conflicts) {
							res.Conflicts[ci].Copy = candidate
						}
					}
				}
			}
		}
		base := bytesDone
		prog := func(d, _ int64) { bytesDone = base + d; report(it.Rel) }
		size, modTime, err := e.downloadFile(ctx, it.Rel, it.Remote, prog)
		if err != nil {
			if !fail(it.Rel, err) {
				return res, e.abort(err)
			}
			advance()
			continue
		}
		if !it.Copy {
			e.idx.Set(it.Rel, entryForNode(it.Remote, size, modTime))
		} else {
			copyMeta[it.Rel] = struct{ size, modTime int64 }{size: size, modTime: modTime}
		}
		res.Downloaded++
		res.Bytes += size
		bytesDone = base + size
		advance()
	}

	// 5. Local deletions (opt-in, two-way only).
	for _, it := range plan.LocalDeletes {
		if err := ctx.Err(); err != nil {
			return res, e.abort(err)
		}
		report(it.Rel)
		p, err := e.localPath(it.Rel)
		if err != nil {
			if !fail(it.Rel, err) {
				return res, e.abort(err)
			}
			advance()
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			if !fail(it.Rel, err) {
				return res, e.abort(err)
			}
			advance()
			continue
		}
		e.idx.Delete(it.Rel)
		res.DeletedLocal++
		advance()
	}

	// runUploadPhase transfers items as new files or revisions, applying
	// results in completion order. workers=1 preserves the sequential order
	// (and failure order) callers/tests already rely on.
	runUploadPhase := func(items []Item, revision bool) (int, int, int64, error) {
		if len(items) == 0 {
			return 0, 0, 0, nil
		}
		workers := e.opts.ParallelFiles
		if workers <= 1 {
			workers = 1
		}
		if workers > len(items) {
			workers = len(items)
		}
		phaseCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		type outcome struct {
			it       Item
			node     *drive.Node
			err      error
			reported int64
		}
		jobs := make(chan int, len(items))
		for i := range items {
			jobs <- i
		}
		close(jobs)
		results := make(chan outcome, len(items))
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					it := items[idx]
					if phaseCtx.Err() != nil {
						results <- outcome{it: it, err: phaseCtx.Err()}
						continue
					}
					report(it.Rel)
					var last atomic.Int64
					prog := func(d, _ int64) {
						delta := d - last.Swap(d)
						if delta <= 0 {
							return
						}
						progMu.Lock()
						bytesDone += delta
						emitLocked(it.Rel)
						progMu.Unlock()
					}
					var node *drive.Node
					var err error
					if revision {
						if it.Remote != nil {
							node, err = e.upload(phaseCtx, it, nil, "", it.Remote, prog)
						}
					} else {
						parentRel, name := splitRel(it.Rel)
						parent := dirs[parentRel]
						if parent == nil {
							err = fmt.Errorf("parent folder %q was not created", parentRel)
						} else {
							node, err = e.upload(phaseCtx, it, parent, name, nil, prog)
						}
					}
					results <- outcome{it: it, node: node, err: err, reported: last.Load()}
				}
			}()
		}
		go func() {
			wg.Wait()
			close(results)
		}()

		uploaded, revised := 0, 0
		var bytes int64
		var fatal error
		for out := range results {
			if fatal != nil {
				continue
			}
			if out.err != nil {
				if !fail(out.it.Rel, out.err) {
					fatal = e.fatalErr(ctx, out.err)
					cancel()
					continue
				}
				advance()
				continue
			}
			if revision && out.it.Remote == nil {
				advance()
				continue
			}
			// Account for plaintext the remote did not report via progress.
			if rem := out.it.Size - out.reported; rem > 0 {
				progMu.Lock()
				bytesDone += rem
				emitLocked(out.it.Rel)
				progMu.Unlock()
			}
			e.idx.Set(out.it.Rel, entryForNode(out.node, out.it.Size, out.it.ModTime))
			if revision {
				revised++
			} else {
				uploaded++
			}
			res.Bytes += out.it.Size
			bytes += out.it.Size
			advance()
		}
		return uploaded, revised, bytes, fatal
	}

	// 6. New files. Conflict-copy uploads run only after their download
	//    succeeded, with the downloaded size and mtime so the index entry
	//    matches the local file on the next run. If a copy upload fails, the
	//    complete local copy stays on disk (unindexed) and is uploaded as an
	//    ordinary new local file on the next run.
	uploadItems := make([]Item, 0, len(plan.Uploads))
	for _, u := range plan.Uploads {
		if u.Copy {
			m, ok := copyMeta[u.Rel]
			if !ok {
				continue
			}
			u.Size, u.ModTime = m.size, m.modTime
		}
		uploadItems = append(uploadItems, u)
	}
	uploaded, _, _, uerr := runUploadPhase(uploadItems, false)
	res.Uploaded += uploaded
	if uerr != nil {
		return res, e.abort(uerr)
	}

	// 7. Changed files, as new revisions: version history keeps the old content.
	// A KeepBoth base revision runs only once its prior remote version has been
	// downloaded and verified locally (copyMeta), never before.
	revisionItems := make([]Item, 0, len(plan.Revisions))
	for _, rv := range plan.Revisions {
		if rv.dependsOnCopy != "" {
			if _, ok := copyMeta[rv.dependsOnCopy]; !ok {
				continue
			}
		}
		revisionItems = append(revisionItems, rv)
	}
	_, revised, _, rerr := runUploadPhase(revisionItems, true)
	res.Revised += revised
	if rerr != nil {
		return res, e.abort(rerr)
	}

	// 8. Remote removals last, so content is never the only casualty of a bad run.
	for _, it := range plan.Deletes {
		if err := ctx.Err(); err != nil {
			return res, e.abort(err)
		}
		report(it.Rel)
		if it.Remote == nil {
			e.idx.Delete(it.Rel)
			advance()
			continue
		}
		if err := e.remote.Trash(ctx, it.Remote); err != nil {
			if !fail(it.Rel, err) {
				return res, e.abort(err)
			}
			advance()
			continue
		}
		e.idx.Delete(it.Rel)
		res.Deleted++
		advance()
	}

	// The server reports stored (encrypted) sizes and revision IDs we only see
	// in a listing; refresh them so the next plan sees an unchanged remote side.
	// A run that did not change the remote already has fresh metadata from the
	// planning listing, so skip the second full walk.
	if remoteMutated || res.Uploaded+res.Revised+res.Deleted > 0 {
		if err := e.refreshRemoteMeta(ctx); err != nil {
			if fatal := e.fatalErr(ctx, err); fatal != nil {
				return res, e.abort(err)
			}
			if e.opts.Log != nil {
				e.opts.Log("refresh remote metadata: " + err.Error())
			}
		}
	}

	if err := e.idx.Save(); err != nil {
		return res, fmt.Errorf("save index: %w", err)
	}
	e.report(Progress{
		Phase: PhaseDone, Done: done, Total: total,
		BytesDone: bytesDone, BytesTotal: bytesTotal,
	})
	return res, nil
}

// refreshRemoteMeta re-lists the remote tree and records the authoritative size,
// revision ID, name, and parent of every indexed node.
func (e *Engine) refreshRemoteMeta(ctx context.Context) error {
	filter := e.newFilter()
	remote, _, err := e.listRemote(ctx, filter)
	if err != nil {
		return err
	}
	seen := make(map[string]string, len(remote))
	for rel, n := range remote {
		ent, known := e.idx.Entries[rel]
		if !known {
			continue
		}
		if other, dup := seen[n.LinkID]; dup && other != rel {
			// Two index paths claim the same remote node: only the path that
			// matches the listing owns the identity.
			continue
		}
		seen[n.LinkID] = rel
		switch {
		case n.Type == drive.NodeTypeFile && ent.Kind == KindFile:
			ent.LinkID = n.LinkID
			ent.RemoteSize = n.Size
			ent.RemoteRev = n.RevisionID
			ent.RemoteName = n.Name
			ent.ParentID = n.ParentLinkID
		case n.Type == drive.NodeTypeFolder && ent.Kind == KindDir:
			ent.LinkID = n.LinkID
			ent.RemoteName = n.Name
			ent.ParentID = n.ParentLinkID
		default:
			continue
		}
		e.idx.Set(rel, ent)
	}
	return nil
}

// upload opens the local file for it and sends it as a new file (existing nil)
// or as a new revision of existing.
func (e *Engine) upload(ctx context.Context, it Item, parent *drive.Node, name string, existing *drive.Node, prog drive.ProgressFunc) (*drive.Node, error) {
	src, err := e.localPath(it.Rel)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	opts := []drive.TransferOption{drive.WithProgress(prog)}
	if e.opts.SpoolDir != "" {
		opts = append(opts, drive.WithSpoolDir(e.opts.SpoolDir))
	}
	if it.ModTime != 0 {
		if mtime := time.Unix(0, it.ModTime); !mtime.IsZero() {
			opts = append(opts, drive.WithModificationTime(mtime))
		}
	}
	if existing != nil {
		return e.remote.UploadRevision(ctx, existing, f, opts...)
	}
	return e.remote.Upload(ctx, parent, name, f, opts...)
}

// freeConflictCopyPath returns a conflict-copy path for rel that is not used
// by the plan, index, scan or listing and does not exist on disk (via Lstat),
// reserving it in plan.used.
func (e *Engine) freeConflictCopyPath(rel string, plan *Plan) (string, error) {
	dst, err := e.localPath(rel)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(dst); os.IsNotExist(err) {
		plan.used[rel] = true
		return rel, nil
	} else if err != nil {
		return "", err
	}
	dir, base := splitRel(rel)
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for i := 2; ; i++ {
		candidate := joinRel(dir, fmt.Sprintf("%s-%d%s", stem, i, ext))
		if plan.used[candidate] || plan.usesPath(candidate) {
			continue
		}
		cdst, err := e.localPath(candidate)
		if err != nil {
			return "", err
		}
		if _, err := os.Lstat(cdst); os.IsNotExist(err) {
			plan.used[candidate] = true
			return candidate, nil
		} else if err != nil {
			return "", err
		}
	}
}

// downloadFile writes a remote file to rel atomically (temp file + rename) and
// returns the local size and mtime it ended up with.
func (e *Engine) downloadFile(ctx context.Context, rel string, node *drive.Node, prog drive.ProgressFunc) (int64, int64, error) {
	dst, err := e.localPath(rel)
	if err != nil {
		return 0, 0, err
	}
	dirRel, _ := splitRel(rel)
	if err := e.ensureLocalDir(dirRel); err != nil {
		return 0, 0, err
	}
	dir := filepath.Dir(dst)
	rc, err := e.remote.Download(ctx, node, drive.WithProgress(prog))
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = rc.Close() }()

	tmp, err := os.CreateTemp(dir, ".hadron-download-*")
	if err != nil {
		return 0, 0, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }() // no-op once renamed
	n, err := io.Copy(tmp, rc)
	if err != nil {
		_ = tmp.Close()
		return 0, 0, err
	}
	if err := tmp.Close(); err != nil {
		return 0, 0, err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return 0, 0, err
	}
	fi, err := os.Stat(dst)
	if err != nil {
		return n, 0, err
	}
	return n, fi.ModTime().UnixNano(), nil
}

// localPath maps a relative path back to the local filesystem. A path that
// would escape LocalRoot lexically or through an intermediate symlink is an
// error, never a write outside the tree.
func (e *Engine) localPath(rel string) (string, error) {
	if filepath.IsAbs(rel) {
		return "", fmt.Errorf("path %q escapes the sync root", rel)
	}
	cleanRel := path.Clean(rel)
	p := filepath.Join(e.opts.LocalRoot, filepath.FromSlash(cleanRel))
	r, err := filepath.Rel(e.opts.LocalRoot, p)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path %q escapes the sync root", rel)
	}
	dirRel, _ := splitRel(cleanRel)
	if err := e.checkLocalDirs(dirRel, false); err != nil {
		return "", err
	}
	return p, nil
}

// ensureLocalDir creates relDir (relative to LocalRoot) one component at a
// time, refusing symlinks and non-directories at every level.
func (e *Engine) ensureLocalDir(relDir string) error {
	if _, err := e.localPath(relDir); err != nil {
		return err
	}
	cleanRel := path.Clean(relDir)
	if cleanRel == "." {
		cleanRel = ""
	}
	return e.checkLocalDirs(cleanRel, true)
}

func (e *Engine) checkLocalDirs(relDir string, create bool) error {
	cur := e.opts.LocalRoot
	if relDir == "" || relDir == "." {
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("unsafe local root %s: not a real directory", cur)
		}
		return nil
	}
	segments := strings.Split(relDir, "/")
	for i, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("path %q has an unsafe segment", relDir)
		}
		cur = filepath.Join(cur, filepath.FromSlash(seg))
		fi, err := os.Lstat(cur)
		if err != nil {
			if !os.IsNotExist(err) {
				return err
			}
			if !create {
				return nil
			}
			if mkErr := os.Mkdir(cur, 0o755); mkErr != nil && !os.IsExist(mkErr) {
				return mkErr
			}
			fi, err = os.Lstat(cur)
			if err != nil {
				return err
			}
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("unsafe symlink in local path %s (component %s)", cur, strings.Join(segments[:i+1], "/"))
		}
		if !fi.IsDir() {
			return fmt.Errorf("local parent %s is not a directory", cur)
		}
	}
	return nil
}

// fatalErr reports whether err must stop the run: cancellation, or a dead
// session the caller has to re-authenticate for.
func (e *Engine) fatalErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if api.Is(err, api.ErrUnauthorized) {
		return err
	}
	return nil
}

// abort saves what is known and returns err unchanged.
func (e *Engine) abort(err error) error {
	e.saveIndexQuietly()
	return err
}

// saveIndexQuietly persists the index, logging (not failing) on error.
func (e *Engine) saveIndexQuietly() {
	if err := e.idx.Save(); err != nil && e.opts.Log != nil {
		e.opts.Log("save index: " + err.Error())
	}
}

// report forwards progress when a listener is configured.
func (e *Engine) report(p Progress) {
	if e.opts.Progress != nil {
		e.opts.Progress(p)
	}
}
