package backup

import (
	"path"
	"strings"
)

// excludeMatcher decides whether a relative path is skipped by a run.
//
// Patterns are matched against slash-separated relative paths:
//
//	"*.tmp"            any file whose base name ends in .tmp
//	".git"             any file or folder named .git, at any depth
//	".git/"            the same, but only directories (and their subtrees)
//	"build/*.log"      paths relative to the sync root
//
// A pattern with a slash is matched against the full relative path; one
// without is matched against the base name of the entry. Excluded directories
// are pruned, so their contents are never scanned.
type excludeMatcher struct {
	byPath []string // patterns containing a slash
	byBase []string // patterns without one
	dirs   map[string]bool
}

// newExcludeMatcher compiles patterns. Empty patterns and blank strings are
// ignored; a malformed pattern simply never matches.
func newExcludeMatcher(patterns []string) excludeMatcher {
	m := excludeMatcher{dirs: map[string]bool{}}
	for _, raw := range patterns {
		p := strings.TrimSpace(raw)
		if p == "" {
			continue
		}
		if strings.HasSuffix(p, "/") {
			p = strings.TrimSuffix(p, "/")
			m.dirs[p] = true
		}
		if strings.Contains(p, "/") {
			m.byPath = append(m.byPath, p)
		} else {
			m.byBase = append(m.byBase, p)
		}
	}
	return m
}

// matches reports whether the relative path is excluded. isDir disambiguates
// directory-only patterns.
func (m excludeMatcher) matches(rel string, isDir bool) bool {
	if len(m.byPath) == 0 && len(m.byBase) == 0 {
		return false
	}
	base := rel
	if i := strings.LastIndexByte(rel, '/'); i >= 0 {
		base = rel[i+1:]
	}
	for _, p := range m.byPath {
		if !isDir && m.dirs[p] {
			continue // directory-only pattern
		}
		if ok, _ := path.Match(p, rel); ok {
			return true
		}
		if isDir && m.dirs[p] && okPathPrefix(p, rel) {
			return true
		}
	}
	for _, p := range m.byBase {
		if !isDir && m.dirs[p] {
			continue // directory-only pattern
		}
		if ok, _ := path.Match(p, base); ok {
			return true
		}
		// A directory-only pattern also matches the subtree of a matching dir
		// when the caller passes full paths; the walker prunes first, so this
		// is belt and braces.
		if isDir && m.dirs[p] && okPathPrefix(p, rel) {
			return true
		}
	}
	return false
}

// excluded reports whether any ancestor directory of rel matches a
// directory-only pattern, which is how a pruned path would be reached if it
// were ever scanned anyway.
func (m excludeMatcher) excluded(rel string, isDir bool) bool {
	if m.matches(rel, isDir) {
		return true
	}
	for {
		i := strings.LastIndexByte(rel, '/')
		if i < 0 {
			return false
		}
		rel = rel[:i]
		if m.matches(rel, true) {
			return true
		}
	}
}

// okPathPrefix reports whether rel is p itself or lies under p/.
func okPathPrefix(p, rel string) bool {
	return rel == p || strings.HasPrefix(rel, p+"/")
}

// isEmpty reports whether the matcher has no patterns at all.
func (m excludeMatcher) isEmpty() bool {
	return len(m.byPath) == 0 && len(m.byBase) == 0
}

// pathFilter combines the exclusion patterns with an optional allowlist.
//
// With no include patterns every path is a candidate, and only Exclude applies
// (the established behaviour). With include patterns, only paths that match one
// — or that live under a matching directory, or that are a directory on the way
// to a match — are synced. Everything else is invisible on both sides: never
// uploaded, never downloaded, never deleted, and dropped from the index.
type pathFilter struct {
	include excludeMatcher
	exclude excludeMatcher
	exact   map[string]bool
}

// newPathFilter compiles the include/exclude patterns.
func newPathFilter(include, exclude []string) pathFilter {
	return pathFilter{
		include: newExcludeMatcher(include),
		exclude: newExcludeMatcher(exclude),
	}
}

// SkipFunc reports whether a slash-separated path relative to the pair root
// (and its subtree, when isDir is true) is excluded or outside Include.
// Callers walking LocalRoot for side tasks (such as stale temp sweeps) use it
// to prune the same directories the engine prunes.
func SkipFunc(include, exclude []string) func(rel string, isDir bool) bool {
	f := newPathFilter(include, exclude)
	return func(rel string, isDir bool) bool {
		if f.exclude.excluded(rel, isDir) {
			return true
		}
		if f.include.isEmpty() {
			return false
		}
		if f.include.matches(rel, isDir) || f.include.coversAncestor(rel) {
			return false
		}
		return !isDir || !f.include.needed(rel)
	}
}

// skip reports whether a path must not be synced.
func (f pathFilter) skip(rel string, isDir bool) bool {
	if f.exact[rel] {
		return true
	}
	base := path.Base(rel)
	if strings.HasPrefix(base, ".pdrive-download-") ||
		strings.HasPrefix(base, ".pdrive-spool-") ||
		strings.HasPrefix(base, ".index-") {
		return true
	}
	if f.exclude.excluded(rel, isDir) {
		return true
	}
	if f.include.isEmpty() {
		return false
	}
	if f.include.matches(rel, isDir) || f.include.coversAncestor(rel) {
		return false
	}
	// Base-name patterns can match at any depth, so keep directories for
	// traversal whenever one is configured; path patterns prune by literal prefix.
	return !isDir || (len(f.include.byBase) == 0 && !f.include.needed(rel))
}

// coversAncestor reports whether an ancestor directory of rel matches a
// pattern, which is how a pattern like "Photos" covers its whole subtree.
func (m excludeMatcher) coversAncestor(rel string) bool {
	for {
		i := strings.LastIndexByte(rel, '/')
		if i < 0 {
			return false
		}
		rel = rel[:i]
		if m.matches(rel, true) {
			return true
		}
	}
}

// needed reports whether a path-pattern directory may contain a match
// ("Photos" for "Photos/2024/*.jpg"). Callers handle base-name patterns separately.
func (m excludeMatcher) needed(dir string) bool {
	for _, p := range m.byPath {
		prefix := literalPrefix(p)
		if prefix == "" {
			return true // e.g. "*/x.jpg": any directory could hold a match
		}
		if dir == prefix || strings.HasPrefix(dir, prefix+"/") || strings.HasPrefix(prefix, dir+"/") {
			return true
		}
	}
	return false
}

// literalPrefix returns the leading, wildcard-free part of a pattern, trimmed to
// a whole path segment. "" means the pattern can match at any depth.
func literalPrefix(p string) string {
	if i := strings.IndexAny(p, "*?["); i >= 0 {
		p = p[:i]
	}
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[:i]
	}
	return ""
}
