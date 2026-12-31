package backup

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/Contraculto/hadron/drive"
)

// Mode selects the direction the engine syncs in.
type Mode int

const (
	// ModeMirrorUp keeps the local folder as the single source of truth: local
	// changes go up, remote changes are reported (and resolved by Policy). This
	// is the default.
	ModeMirrorUp Mode = iota
	// ModeTwoWay also brings remote changes down: new files, new revisions,
	// renames/moves, and (opt-in) deletions.
	ModeTwoWay
)

// String renders the mode as stored in configuration files.
func (m Mode) String() string {
	if m == ModeTwoWay {
		return "two-way"
	}
	return "mirror"
}

// ModeFromString parses a stored mode name; unknown values mean ModeMirrorUp.
func ModeFromString(s string) Mode {
	if s == "two-way" {
		return ModeTwoWay
	}
	return ModeMirrorUp
}

// Policy decides what a conflict resolves to.
type Policy int

const (
	// LocalWins uploads the local version as a new revision. Nothing is lost:
	// the previous remote revision stays in the file's version history. This is
	// the default for ModeMirrorUp, because a backup folder is authoritative.
	LocalWins Policy = iota
	// RemoteWins leaves the conflict alone and only reports it.
	RemoteWins
	// KeepBoth settles the original path on the local version: it uploads the
	// local file as a revision of the remote file, downloads the prior remote
	// version under a conflict-copy name and uploads that copy as a new remote
	// file in the same run, recording both paths in the index. This is the
	// default for ModeTwoWay.
	KeepBoth
	// PreferRemote overwrites the local file with the remote version.
	PreferRemote
)

// Item is one planned operation. Remote is set for revisions, deletes, and
// downloads.
type Item struct {
	Rel     string // slash-separated path relative to the backup root
	Size    int64
	ModTime int64 // UnixNano, as scanned locally
	Remote  *drive.Node
	// Copy marks a conflict-copy transfer: on a Download the target path is not
	// the remote node's own path, so it must not inherit the remote node's
	// LinkID in the index; on an Upload it is the matching new-file upload of
	// that downloaded copy (size and mtime filled from the download).
	Copy bool
	// dependsOnCopy, on a KeepBoth base-path revision, is the conflict-copy
	// path whose download must succeed locally before the revision uploads.
	dependsOnCopy string
}

// LocalMove renames or moves a local file to follow a remote rename.
type LocalMove struct {
	From    string // current relative path
	To      string // target relative path
	Node    *drive.Node
	Size    int64 // local size at scan time
	ModTime int64 // local mtime (ns) at scan time
}

// RemoteMove moves or renames an existing remote node to follow an
// unambiguous local rename (planned only when Remote implements Move).
type RemoteMove struct {
	From    string // previous relative path
	To      string // new relative path
	Node    *drive.Node
	Size    int64 // local size at scan time
	ModTime int64 // local mtime (ns) at scan time
}

// Conflict is a path the engine refused to decide silently.
type Conflict struct {
	Rel    string
	Reason string
	// Copy is the relative path of the conflict copy written next to the local
	// file when KeepBoth preserved both versions. Copy is populated in the
	// run report so callers can tell the user where the other version went.
	Copy string
	// Resolved is true when the plan's chosen policy already schedules a
	// resolving transfer (KeepBoth copy + base revision, LocalWins revision
	// or PreferRemote download). False means caller review is still needed
	// (for example a file/folder collision or a no-op policy choice).
	Resolved bool
}

// Plan is the diff between the local tree, the remote tree, and the index.
// Building a plan performs no writes.
type Plan struct {
	// Remote side.
	Folders []Item // remote folders to create
	Deletes []Item // remote files/folders to trash (only with DeleteRemote)

	// Local side (two-way only).
	LocalFolders []Item      // local folders to create
	Downloads    []Item      // remote content to write locally
	LocalMoves   []LocalMove // local renames/moves following remote renames
	LocalDeletes []Item      // local files to remove (only with DeleteLocal)

	// Content transfer.
	Uploads     []Item       // new local files
	Revisions   []Item       // local files replacing their remote counterpart
	RemoteMoves []RemoteMove // remote renames following unambiguous local renames

	Conflicts []Conflict
	Unchanged int

	adopt  map[string]Entry // index entries to record without an operation
	forget []string         // index entries to drop
	// unsafeSkipped records index entries forgotten because their names are
	// unsafe to list, so the engine can log them.
	unsafeSkipped []string
	// used reserves paths claimed by the scan, listing, index or this plan so
	// conflict copies never collide with an existing local or remote file.
	used map[string]bool
}

// Pending returns how many mutating operations the plan contains.
func (p Plan) Pending() int {
	return len(p.Folders) + len(p.Deletes) + len(p.LocalFolders) + len(p.Downloads) +
		len(p.LocalMoves) + len(p.LocalDeletes) + len(p.Uploads) + len(p.Revisions) +
		len(p.RemoteMoves)
}

// PlanSummary is a compact count summary of a Plan, suitable for preview UI.
type PlanSummary struct {
	Folders      int
	LocalFolders int
	Uploads      int
	Revisions    int
	Downloads    int
	LocalMoves   int
	RemoteMoves  int
	Deletes      int
	LocalDeletes int
	Conflicts    int
	Unchanged    int
}

// Summary returns the operation counts of the plan.
func (p Plan) Summary() PlanSummary {
	return PlanSummary{
		Folders:      len(p.Folders),
		LocalFolders: len(p.LocalFolders),
		Uploads:      len(p.Uploads),
		Revisions:    len(p.Revisions),
		Downloads:    len(p.Downloads),
		LocalMoves:   len(p.LocalMoves),
		RemoteMoves:  len(p.RemoteMoves),
		Deletes:      len(p.Deletes),
		LocalDeletes: len(p.LocalDeletes),
		Conflicts:    len(p.Conflicts),
		Unchanged:    p.Unchanged,
	}
}

// planOptions bundles the knobs that shape a plan.
type planOptions struct {
	mode         Mode
	policy       Policy
	deleteRemote bool
	deleteLocal  bool
	// force overrides the policy for individual paths: the answer the user
	// gave to a conflict ("keep local" / "keep remote"), applied on the next
	// run and then forgotten by the caller.
	force map[string]Policy
	// skippedRemoteIDs are link IDs the remote walk could not list because
	// their name — or an ancestor's — is unsafe. Their absence from the
	// listing proves nothing: never delete or re-upload for them.
	skippedRemoteIDs map[string]bool
	// moveRemote enables planning parent moves when Remote supports Move.
	moveRemote bool
	// renameRemote enables planning remote name changes when Remote supports Rename.
	renameRemote bool
}

// policyFor returns the policy for one path: the user's one-shot override when
// there is one, else the pair's policy.
func (o planOptions) policyFor(rel string) Policy {
	if p, ok := o.force[rel]; ok {
		return p
	}
	return o.policy
}

// splitRel splits a slash-separated relative path into dir and base.
func splitRel(rel string) (dir, base string) {
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		return rel[:i], rel[i+1:]
	}
	return "", rel
}

// joinRel joins a directory and a base name, treating "" as the root.
func joinRel(dir, base string) string {
	if dir == "" {
		return base
	}
	return dir + "/" + base
}

// buildPlan diffs the three snapshots. See the design doc for the table of
// rules; the important invariant is that remote content is never deleted unless
// the caller opted in and the remote side has not changed since the last sync.
func buildPlan(local []localEntry, remote map[string]*drive.Node, idx *Index, o planOptions) Plan {
	plan := Plan{adopt: map[string]Entry{}, used: map[string]bool{}}

	localFiles := map[string]localEntry{}
	localDirs := map[string]localEntry{}
	for _, l := range local {
		plan.used[l.Rel] = true
		if l.Dir {
			localDirs[l.Rel] = l
		} else {
			localFiles[l.Rel] = l
		}
	}
	for rel := range remote {
		plan.used[rel] = true
	}
	for rel := range idx.Entries {
		plan.used[rel] = true
	}
	// The remote side keyed by link ID: a node that moved keeps its identity.
	remoteByID := make(map[string]*drive.Node, len(remote))
	remotePathByID := make(map[string]string, len(remote))
	for rel, n := range remote {
		remoteByID[n.LinkID] = n
		remotePathByID[n.LinkID] = rel
	}
	// Link IDs the index knows about: their local counterpart is handled by the
	// local-side pass, never by the "remote-only" pass.
	indexedIDs := make(map[string]bool, len(idx.Entries))
	for _, e := range idx.Entries {
		if e.LinkID != "" {
			indexedIDs[e.LinkID] = true
		}
	}

	planDirectories(&plan, local, remote, idx, o, remoteByID)
	renames := map[string]RemoteMove{}
	renameTargets := map[string]bool{}
	if o.mode == ModeTwoWay && (o.moveRemote || o.renameRemote) {
		renames, renameTargets = planLocalRenames(&plan, remote, remoteByID, remotePathByID, idx, o, localFiles, localDirs)
	}
	if o.mode == ModeTwoWay {
		planTwoWayFiles(&plan, local, remote, remoteByID, indexedIDs, idx, o, localFiles, localDirs, renameTargets)
	} else {
		planMirrorFiles(&plan, local, remote, idx, o, localFiles, localDirs)
	}
	planDeletions(&plan, remote, remoteByID, remotePathByID, idx, o, localFiles, localDirs, renames)

	sortItems(plan.Folders)
	sortItems(plan.LocalFolders)
	sortItems(plan.Uploads)
	sortItems(plan.Revisions)
	sortItems(plan.Downloads)
	sortItems(plan.Deletes)
	sortItems(plan.LocalDeletes)
	sort.SliceStable(plan.LocalMoves, func(i, j int) bool { return plan.LocalMoves[i].To < plan.LocalMoves[j].To })
	sort.SliceStable(plan.RemoteMoves, func(i, j int) bool { return plan.RemoteMoves[i].To < plan.RemoteMoves[j].To })
	return plan
}

// planDirectories reconciles folders on both sides.
func planDirectories(plan *Plan, local []localEntry, remote map[string]*drive.Node, idx *Index, o planOptions, remoteByID map[string]*drive.Node) {
	for _, l := range local {
		if !l.Dir {
			continue
		}
		r, exists := remote[l.Rel]
		if !exists {
			plan.Folders = append(plan.Folders, Item{Rel: l.Rel})
			continue
		}
		if r.Type != drive.NodeTypeFolder {
			plan.Conflicts = append(plan.Conflicts, Conflict{
				Rel:    l.Rel,
				Reason: "a remote file already has this name",
			})
			continue
		}
		if e, known := idx.Entries[l.Rel]; !known || e.Kind != KindDir || e.LinkID != r.LinkID {
			plan.adopt[l.Rel] = Entry{Kind: KindDir, LinkID: r.LinkID, RemoteName: r.Name, ParentID: r.ParentLinkID}
		}
	}
	if o.mode != ModeTwoWay {
		return
	}
	// Remote folders the index knows nothing about are mirrored down.
	localDirs := make(map[string]localEntry)
	for _, l := range local {
		if l.Dir {
			localDirs[l.Rel] = l
		}
	}
	for rel, r := range remote {
		if r.Type != drive.NodeTypeFolder {
			continue
		}
		if _, localExists := localDirs[rel]; localExists {
			continue
		}
		if e, known := idx.Entries[rel]; known && e.Kind == KindDir && e.LinkID == r.LinkID {
			continue // local deletion is handled by the deletion pass
		}
		plan.LocalFolders = append(plan.LocalFolders, Item{Rel: rel, Remote: r})
	}
}

// planMirrorFiles is the one-way, local-authoritative file pass.
func planMirrorFiles(plan *Plan, local []localEntry, remote map[string]*drive.Node, idx *Index, o planOptions, localFiles, localDirs map[string]localEntry) {
	for _, l := range local {
		if l.Dir {
			continue
		}
		r, ok := remote[l.Rel]
		if !ok {
			if e, known := idx.Entries[l.Rel]; known && o.skippedRemoteIDs[e.LinkID] {
				// The remote node was renamed to a name the walk refuses to
				// list: it still exists, so re-uploading would stack a
				// duplicate. Forget the entry instead.
				plan.forget = append(plan.forget, l.Rel)
				plan.unsafeSkipped = append(plan.unsafeSkipped, l.Rel)
				continue
			}
			plan.Uploads = append(plan.Uploads, Item{Rel: l.Rel, Size: l.Size, ModTime: l.ModTime})
			continue
		}
		if r.Type == drive.NodeTypeFolder {
			plan.Conflicts = append(plan.Conflicts, Conflict{
				Rel:    l.Rel,
				Reason: "a remote folder already has this name",
			})
			continue
		}

		e, known := idx.Entries[l.Rel]
		if !known || e.Kind != KindFile || e.LinkID != r.LinkID {
			plan.Conflicts = append(plan.Conflicts, Conflict{
				Rel:    l.Rel,
				Reason: "remote file exists with no sync record",
			})
			if o.policyFor(l.Rel) == LocalWins {
				plan.Revisions = append(plan.Revisions, Item{Rel: l.Rel, Size: l.Size, ModTime: l.ModTime, Remote: r})
				plan.Conflicts[len(plan.Conflicts)-1].Resolved = true
			}
			continue
		}
		switch {
		case !localChanged(l, e) && !remoteChanged(r, e):
			plan.Unchanged++
		case localChanged(l, e) && !remoteChanged(r, e):
			plan.Revisions = append(plan.Revisions, Item{Rel: l.Rel, Size: l.Size, ModTime: l.ModTime, Remote: r})
		default:
			reason := "remote file changed since the last sync"
			if localChanged(l, e) {
				reason = "changed locally and remotely"
			}
			plan.Conflicts = append(plan.Conflicts, Conflict{Rel: l.Rel, Reason: reason})
			if o.policyFor(l.Rel) == LocalWins {
				plan.Revisions = append(plan.Revisions, Item{Rel: l.Rel, Size: l.Size, ModTime: l.ModTime, Remote: r})
				plan.Conflicts[len(plan.Conflicts)-1].Resolved = true
			}
		}
	}
}

// planTwoWayFiles brings remote changes down and local changes up.
func planTwoWayFiles(plan *Plan, local []localEntry, remote map[string]*drive.Node, remoteByID map[string]*drive.Node, indexedIDs map[string]bool, idx *Index, o planOptions, localFiles, localDirs map[string]localEntry, renameTargets map[string]bool) {
	for _, l := range local {
		if l.Dir || renameTargets[l.Rel] {
			continue
		}
		r := remote[l.Rel]
		e, known := idx.Entries[l.Rel]
		knownFile := known && e.Kind == KindFile

		if r != nil && (!knownFile || e.LinkID != r.LinkID) {
			// Both sides hold a file at this path, and the index cannot say they
			// are the same one: independent files.
			plan.Conflicts = append(plan.Conflicts, Conflict{
				Rel:    l.Rel,
				Reason: "a different remote file already has this name",
			})
			resolveConflict(plan, o.policyFor(l.Rel), l, r)
			continue
		}

		if r == nil {
			if !knownFile {
				plan.Uploads = append(plan.Uploads, Item{Rel: l.Rel, Size: l.Size, ModTime: l.ModTime})
				continue
			}
			if moved, onRemote := remoteByID[e.LinkID]; onRemote {
				// The remote node still exists, under another name or parent:
				// the remote side renamed/moved it.
				to := joinRel(parentRelOf(moved, remote), moved.Name)
				if !localChanged(l, e) {
					plan.LocalMoves = append(plan.LocalMoves, LocalMove{
						From: l.Rel, To: to, Node: moved,
						Size: l.Size, ModTime: l.ModTime,
					})
					if remoteChanged(moved, e) {
						plan.Downloads = append(plan.Downloads, Item{Rel: to, Remote: moved})
					}
					continue
				}
				// Renamed remotely and edited locally: keep both.
				plan.Uploads = append(plan.Uploads, Item{Rel: l.Rel, Size: l.Size, ModTime: l.ModTime})
				plan.Downloads = append(plan.Downloads, Item{Rel: to, Remote: moved})
				continue
			}
			if o.skippedRemoteIDs[e.LinkID] {
				// The remote node was renamed to a name the walk refuses to
				// list: "gone" may just mean "unlistable". Forget the entry,
				// never delete.
				plan.forget = append(plan.forget, l.Rel)
				plan.unsafeSkipped = append(plan.unsafeSkipped, l.Rel)
				continue
			}
			// The remote node is gone: deleted elsewhere.
			if !localChanged(l, e) {
				if o.deleteLocal {
					plan.LocalDeletes = append(plan.LocalDeletes, Item{Rel: l.Rel})
				}
				// Without DeleteLocal the entry is kept as an inert record:
				// the deletion is ignored rather than undone by a re-upload.
				continue
			}
			plan.Uploads = append(plan.Uploads, Item{Rel: l.Rel, Size: l.Size, ModTime: l.ModTime})
			continue
		}

		// r != nil, and either the index matches it or there is no record.
		if !knownFile || e.LinkID != r.LinkID {
			// Remote-only file (no local at this exact path is impossible here:
			// l is a local file) → independent files.
			plan.Conflicts = append(plan.Conflicts, Conflict{
				Rel:    l.Rel,
				Reason: "a different remote file already has this name",
			})
			resolveConflict(plan, o.policyFor(l.Rel), l, r)
			continue
		}
		switch {
		case !localChanged(l, e) && !remoteChanged(r, e):
			plan.Unchanged++
		case localChanged(l, e) && !remoteChanged(r, e):
			plan.Revisions = append(plan.Revisions, Item{Rel: l.Rel, Size: l.Size, ModTime: l.ModTime, Remote: r})
		case !localChanged(l, e) && remoteChanged(r, e):
			plan.Downloads = append(plan.Downloads, Item{Rel: l.Rel, Remote: r})
		default:
			plan.Conflicts = append(plan.Conflicts, Conflict{Rel: l.Rel, Reason: "changed locally and remotely"})
			resolveConflict(plan, o.policyFor(l.Rel), l, r)
		}
	}

	// Remote files with no local counterpart at all.
	for rel, r := range remote {
		if r.Type != drive.NodeTypeFile {
			continue
		}
		if _, exists := localFiles[rel]; exists {
			continue // handled above
		}
		if indexedIDs[r.LinkID] {
			continue // the index knows this node: handled by the local-side passes
		}
		plan.Downloads = append(plan.Downloads, Item{Rel: rel, Remote: r})
	}
}

// planDeletions reconciles paths that exist in the index but no longer exist
// locally. Remote deletions are covered by the local-side passes.
func planDeletions(plan *Plan, remote map[string]*drive.Node, remoteByID map[string]*drive.Node, remotePathByID map[string]string, idx *Index, o planOptions, localFiles, localDirs map[string]localEntry, renames map[string]RemoteMove) {
	for rel, e := range idx.Entries {
		if _, movedRemote := renames[rel]; movedRemote {
			continue
		}
		if unsafeRelPath(rel) {
			// The remote walk refuses to list this name, so its absence from
			// the listing proves nothing: forget the entry, never delete.
			plan.forget = append(plan.forget, rel)
			plan.unsafeSkipped = append(plan.unsafeSkipped, rel)
			continue
		}
		if _, stillLocal := localFiles[rel]; stillLocal {
			continue
		}
		if _, stillLocal := localDirs[rel]; stillLocal {
			continue
		}
		if e.Kind == KindDir {
			// Mirror mode never trashes folders (unchanged behaviour); two-way
			// mode may, but only when the folder is empty.
			if r, onRemote := remote[rel]; o.mode == ModeTwoWay && onRemote && o.deleteRemote && remoteFolderEmpty(remote, rel) {
				plan.Deletes = append(plan.Deletes, Item{Rel: rel, Remote: r})
				continue
			}
			if o.mode != ModeTwoWay {
				plan.forget = append(plan.forget, rel)
			}
			continue
		}

		r, onRemote := remote[rel]
		if o.mode == ModeTwoWay {
			// Identity-based: the remote copy may have been renamed.
			r, onRemote = remoteByID[e.LinkID]
		}
		if !onRemote {
			plan.forget = append(plan.forget, rel) // gone on both sides
			continue
		}
		if remoteChanged(r, e) {
			// The remote copy changed while the local one was deleted: never
			// destroy remote data. Keep it and let the next run download it.
			plan.Conflicts = append(plan.Conflicts, Conflict{
				Rel:    rel,
				Reason: "deleted locally but changed remotely; keeping the remote copy",
			})
			plan.forget = append(plan.forget, rel)
			continue
		}
		if o.deleteRemote {
			// The node may have been renamed remotely; trash it by identity.
			plan.Deletes = append(plan.Deletes, Item{Rel: rel, Remote: r})
			continue
		}
		if o.mode != ModeTwoWay {
			plan.forget = append(plan.forget, rel)
		}
		// Two-way mode keeps the record so the next run does not download the
		// file back onto a path the user just deleted.
	}
}

// resolveConflict applies the configured policy to a conflict that already has
// a Conflict entry in the plan.
func resolveConflict(plan *Plan, policy Policy, l localEntry, r *drive.Node) {
	if len(plan.Conflicts) == 0 {
		return
	}
	last := &plan.Conflicts[len(plan.Conflicts)-1]
	switch policy {
	case LocalWins:
		plan.Revisions = append(plan.Revisions, Item{Rel: l.Rel, Size: l.Size, ModTime: l.ModTime, Remote: r})
		last.Resolved = true
	case PreferRemote:
		plan.Downloads = append(plan.Downloads, Item{Rel: l.Rel, Remote: r})
		last.Resolved = true
	case KeepBoth:
		// Settle the base path on the local version (uploaded as a revision)
		// and keep the prior remote version once under copyRel on both sides.
		copyRel := conflictCopyPath(l.Rel, *plan)
		plan.used[copyRel] = true
		plan.Downloads = append(plan.Downloads, Item{Rel: copyRel, Remote: r, Copy: true})
		plan.Uploads = append(plan.Uploads, Item{Rel: copyRel, Copy: true})
		plan.Revisions = append(plan.Revisions, Item{Rel: l.Rel, Size: l.Size, ModTime: l.ModTime, Remote: r, dependsOnCopy: copyRel})
		last.Copy = copyRel
		last.Resolved = true
	case RemoteWins:
		// No operation planned; caller still owns resolution.
	}
}

// planLocalRenames pairs unambiguous local file renames with unchanged remote
// nodes so Run can move the remote node instead of uploading and trashing it.
// A pair is unambiguous only when exactly one removed index path and one added
// local path share the same (size, mtime) fingerprint and nothing else changed
// about the remote node. Ambiguous groups are left to normal planning.
func planLocalRenames(plan *Plan, remote map[string]*drive.Node, remoteByID map[string]*drive.Node, remotePathByID map[string]string, idx *Index, o planOptions, localFiles, localDirs map[string]localEntry) (map[string]RemoteMove, map[string]bool) {
	type fingerprint struct {
		size  int64
		mtime int64
	}
	removed := map[fingerprint][]string{}
	for rel, e := range idx.Entries {
		if e.Kind != KindFile || unsafeRelPath(rel) || o.skippedRemoteIDs[e.LinkID] {
			continue
		}
		if _, stillLocal := localFiles[rel]; stillLocal {
			continue
		}
		if _, stillLocal := localDirs[rel]; stillLocal {
			continue
		}
		r, onRemote := remoteByID[e.LinkID]
		if !onRemote || r.Type != drive.NodeTypeFile || remotePathByID[e.LinkID] != rel || remoteChanged(r, e) {
			continue
		}
		key := fingerprint{size: e.Size, mtime: e.ModTime}
		removed[key] = append(removed[key], rel)
	}

	added := map[fingerprint][]localEntry{}
	for rel, l := range localFiles {
		if _, known := idx.Entries[rel]; known || remote[rel] != nil || unsafeRelPath(rel) {
			continue
		}
		dir, _ := splitRel(rel)
		if dir != "" {
			d, ok := remote[dir]
			if !ok || d.Type != drive.NodeTypeFolder {
				continue // target remote folder must already exist for Move
			}
		}
		key := fingerprint{size: l.Size, mtime: l.ModTime}
		added[key] = append(added[key], l)
	}

	renames := map[string]RemoteMove{}
	targets := map[string]bool{}
	for key, olds := range removed {
		news := added[key]
		if len(olds) != 1 || len(news) != 1 {
			continue // ambiguous: fall back to upload + delete/retention
		}
		from := olds[0]
		l := news[0]
		oldDir, oldBase := splitRel(from)
		newDir, newBase := splitRel(l.Rel)
		if newDir != oldDir && !o.moveRemote {
			continue
		}
		if newBase != oldBase && !o.renameRemote {
			continue
		}
		r := remoteByID[idx.Entries[from].LinkID]
		renames[from] = RemoteMove{From: from, To: l.Rel, Node: r, Size: l.Size, ModTime: l.ModTime}
		targets[l.Rel] = true
		plan.RemoteMoves = append(plan.RemoteMoves, renames[from])
	}
	return renames, targets
}

// conflictCopyPath returns a free path for a conflict copy of rel, avoiding
// paths claimed by the scan, listing, index or plan.
func conflictCopyPath(rel string, plan Plan) string {
	dir, base := splitRel(rel)
	ext := path.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	stamp := time.Now().Format("2006-01-02 150405")
	candidate := joinRel(dir, fmt.Sprintf("%s (conflict %s)%s", stem, stamp, ext))
	for i := 2; ; i++ {
		if !plan.usesPath(candidate) {
			return candidate
		}
		candidate = joinRel(dir, fmt.Sprintf("%s (conflict %s-%d)%s", stem, stamp, i, ext))
	}
}

// usesPath reports whether rel is claimed by the tree, index, or plan.
func (p Plan) usesPath(rel string) bool {
	if p.used[rel] {
		return true
	}
	for _, items := range [][]Item{p.Uploads, p.Revisions, p.Downloads} {
		for _, it := range items {
			if it.Rel == rel {
				return true
			}
		}
	}
	for _, mv := range p.LocalMoves {
		if mv.To == rel {
			return true
		}
	}
	return false
}

// localChanged reports whether the local file differs from the last sync.
func localChanged(l localEntry, e Entry) bool {
	return l.Size != e.Size || l.ModTime != e.ModTime
}

// remoteChanged reports whether the remote file changed since the last sync.
// Revision IDs are authoritative; indexes without one fall back to size.
func remoteChanged(r *drive.Node, e Entry) bool {
	if e.RemoteRev != "" {
		return r.RevisionID != e.RemoteRev
	}
	return r.Size != e.RemoteSize
}

// entryForNode records a remote node plus the local state it was synced to.
func entryForNode(n *drive.Node, size, modTime int64) Entry {
	return Entry{
		Kind:       KindFile,
		LinkID:     n.LinkID,
		Size:       size,
		ModTime:    modTime,
		RemoteSize: n.Size,
		RemoteRev:  n.RevisionID,
		RemoteName: n.Name,
		ParentID:   n.ParentLinkID,
	}
}

// parentRelOf computes the remote node's path from the listing it came from.
// Proton's listing does not carry paths, so the caller passes the listing; this
// helper is only used for remote rename targets, where the node's name and its
// parent's path are both known from the listing.
func parentRelOf(n *drive.Node, remote map[string]*drive.Node) string {
	for rel, candidate := range remote {
		if candidate.LinkID == n.LinkID {
			dir, _ := splitRel(rel)
			return dir
		}
	}
	// Fall back to the parent link's own path.
	for rel, candidate := range remote {
		if candidate.LinkID == n.ParentLinkID {
			return rel
		}
	}
	return ""
}

// remoteFolderEmpty reports whether the remote listing has no children under rel.
func remoteFolderEmpty(remote map[string]*drive.Node, rel string) bool {
	prefix := rel + "/"
	for other := range remote {
		if strings.HasPrefix(other, prefix) {
			return false
		}
	}
	return true
}

// sortItems orders items by relative path. Lexicographic order over
// slash-separated paths puts every folder before its children (a parent is a
// strict prefix of its children), which is the order creation needs.
func sortItems(items []Item) {
	sort.Slice(items, func(i, j int) bool { return items[i].Rel < items[j].Rel })
}
