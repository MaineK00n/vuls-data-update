package util

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pkg/errors"
)

func CacheDir() string {
	cacheDir, err := os.UserCacheDir()
	if err != nil {
		cacheDir = os.TempDir()
	}
	dir := filepath.Join(cacheDir, "vuls-data-update")
	return dir
}

func Unique[T comparable](s []T) []T {
	m := make(map[T]struct{})
	for _, v := range s {
		m[v] = struct{}{}
	}
	return slices.Collect(maps.Keys(m))
}

type IndexChunk struct {
	From, To int
}

func ChunkSlice(length int, chunkSize int) <-chan IndexChunk {
	ch := make(chan IndexChunk)

	go func() {
		defer close(ch)

		for i := 0; i < length; i += chunkSize {
			idx := IndexChunk{i, i + chunkSize}
			if length < idx.To {
				idx.To = length
			}
			ch <- idx
		}
	}()

	return ch
}

type writeOption struct {
	allowInvalidUTF8 bool
}

type WriteOption interface {
	apply(*writeOption)
}

type allowInvalidUTF8Option bool

func (o allowInvalidUTF8Option) apply(opts *writeOption) {
	opts.allowInvalidUTF8 = bool(o)
}

func WithAllowInvalidUTF8(allow bool) WriteOption {
	return allowInvalidUTF8Option(allow)
}

func Write(path string, content any, opts ...WriteOption) error {
	options := &writeOption{
		allowInvalidUTF8: false,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := os.MkdirAll(filepath.Dir(path), os.ModePerm); err != nil {
		return errors.Wrapf(err, "mkdir %s", filepath.Dir(path))
	}

	f, err := os.Create(path)
	if err != nil {
		return errors.Wrapf(err, "create %s", path)
	}
	defer f.Close()

	if err := json.MarshalWrite(f, content, jsontext.WithIndent("\t"), json.Deterministic(true), jsontext.AllowInvalidUTF8(options.allowInvalidUTF8)); err != nil {
		return errors.Wrap(err, "encode json")
	}

	return nil
}

type removeOption struct {
	keeps []string
}

type RemoveOption interface {
	apply(*removeOption)
}

type keepOption []string

func (o keepOption) apply(opts *removeOption) {
	opts.keeps = o
}

// WithKeep sets which entries directly under root RemoveAll leaves alone. It
// states the whole set rather than adding to the default, so that every set is
// reachable -- including the empty one, which is how a tree is emptied
// completely:
//
//	RemoveAll(dir)                            // .git
//	RemoveAll(dir, WithKeep(".git", "raw"))   // .git and raw
//	RemoveAll(dir, WithKeep("raw"))           // raw ALONE -- .git is deleted
//	RemoveAll(dir, WithKeep())                // nothing; empties dir
//
// Note the third line. .git carries the history the tree is distributed as, so
// a call meaning to widen the default has to name it: WithKeep(".git", ...).
// Passing the option repeatedly replaces rather than accumulates, the last one
// winning, as with every other option here.
//
// It exists for sources whose tree is only partly fetch-generated -- where some
// of it is produced by another step and cannot be rebuilt by a fetch. Naming
// what to keep, rather than narrowing the call to the subdirectory the fetch
// does own, is what keeps the rest of the tree swept: a file an older version
// of a fetcher wrote and the current one does not is still removed.
//
// Names are matched against the entry's own name, so WithKeep("raw") keeps
// "raw" and not "rawdata".
func WithKeep(names ...string) RemoveOption {
	return keepOption(names)
}

// RemoveAll empties root, keeping whatever WithKeep names -- .git when the
// option is not given.
//
// That default is .git because it carries the history the tree is distributed
// as, which no fetch writes and every fetch would otherwise destroy.
func RemoveAll(root string, opts ...RemoveOption) error {
	options := &removeOption{
		keeps: []string{".git"},
	}

	for _, o := range opts {
		o.apply(options)
	}

	// root is a path, not a pattern. Globbing root/* would empty whatever a
	// root holding [ or * matched instead, and leave root itself as it was.
	// It is cleaned, as filepath.Join cleans it for every write under root:
	// read as given, "" is missing, and a/../b is reached through a, which may
	// not exist or may link elsewhere.
	dir := filepath.Clean(root)
	es, err := os.ReadDir(dir)
	if err != nil {
		// A root that does not exist yet, as before a first fetch, is empty.
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return errors.Wrapf(err, "read dir %s", dir)
	}
	for _, e := range es {
		if slices.Contains(options.keeps, e.Name()) {
			continue
		}
		p := filepath.Join(dir, e.Name())
		if err := os.RemoveAll(p); err != nil {
			return errors.Wrapf(err, "remove %s", p)
		}
	}
	return nil
}

// MoveUnderRaw readies dir for a fetcher that keeps, under dir/raw, trees no
// fetch can rebuild, before it sweeps dir with RemoveAll(dir, WithKeep(".git",
// "raw")) and then raw/ with RemoveAll(filepath.Join(dir, "raw"),
// WithKeep(names...)).
//
// A repository last fetched before its fetcher wrote under raw/ holds those
// trees at its top, where the first sweep would take them away, so each one
// named is moved from there under raw/. A tree at both places is an error, and
// then nothing is moved: which of the two is whole cannot be told, and the
// sweep would take away the one at the top.
//
// A move that fails puts back the ones before it, and takes away the raw/ made
// for them, so the error leaves dir as it was: the extractor reads raw/ once
// there is one, an empty one included, in place of the trees at the top.
//
// dir/raw has to be a directory, and not a link to one: the second sweep would
// read through a link and empty what it points to. Anything else there is an
// error.
func MoveUnderRaw(dir string, names ...string) error {
	raw := filepath.Join(dir, "raw")
	existed := true
	switch fi, err := os.Lstat(raw); {
	case errors.Is(err, fs.ErrNotExist):
		existed = false
	case err != nil:
		return errors.Wrapf(err, "lstat %s", raw)
	case fi.Mode()&fs.ModeSymlink != 0:
		return errors.Errorf("unexpected %s. expected: %s, actual: %s", raw, "a directory", "a symbolic link")
	case !fi.IsDir():
		return errors.Errorf("unexpected %s. expected: %s, actual: %s", raw, "a directory", "a file")
	}

	moves := make([]string, 0, len(names))
	for _, name := range names {
		if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "raw" {
			return errors.Errorf("unexpected name. expected: %s, actual: %q", "an entry directly under the directory, other than raw", name)
		}
		if slices.Contains(moves, name) {
			continue
		}

		from, to := filepath.Join(dir, name), filepath.Join(raw, name)
		if _, err := os.Lstat(from); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return errors.Wrapf(err, "lstat %s", from)
		}
		switch _, err := os.Lstat(to); {
		case err == nil:
			return errors.Errorf("unexpected %s. expected: either %s or %s, actual: both", name, from, to)
		case !errors.Is(err, fs.ErrNotExist):
			return errors.Wrapf(err, "lstat %s", to)
		}
		moves = append(moves, name)
	}
	if len(moves) == 0 {
		return nil
	}

	if err := os.MkdirAll(raw, 0755); err != nil {
		return errors.Wrapf(err, "mkdir %s", raw)
	}
	for i, name := range moves {
		from, to := filepath.Join(dir, name), filepath.Join(raw, name)
		if err := os.Rename(from, to); err != nil {
			err = errors.Wrapf(err, "rename %s to %s", from, to)
			for _, moved := range moves[:i] {
				back, top := filepath.Join(raw, moved), filepath.Join(dir, moved)
				if uerr := os.Rename(back, top); uerr != nil {
					return errors.Wrapf(uerr, "%v, then rename %s back to %s", err, back, top)
				}
			}
			if !existed {
				if uerr := os.Remove(raw); uerr != nil {
					return errors.Wrapf(uerr, "%v, then remove %s", err, raw)
				}
			}
			return err
		}
	}
	return nil
}

type ensureOption struct {
	ignores    []string
	requires   []string
	allowEmpty bool
}

type EnsureOption interface {
	apply(*ensureOption)
}

type ignoreOption []string

func (o ignoreOption) apply(opts *ensureOption) {
	opts.ignores = o
}

// WithIgnore sets which entries directly under root EnsureWritten does not
// count as written, because they are there whatever the fetch got: .git when
// the option is not given, a tree RemoveAll was told to keep, and a file the
// fetcher writes before it has fetched anything, such as a README. Like
// WithKeep, it states the whole set rather than adding to the default, so name
// .git alongside the rest, and a name matches an entry's own name.
//
// The two sets differ. What RemoveAll keeps is ignored here too, but a README
// is not kept: it is removed and written again by every fetch, and still says
// nothing about whether that fetch got anything.
func WithIgnore(names ...string) EnsureOption {
	return ignoreOption(names)
}

type requireOption []string

func (o requireOption) apply(opts *ensureOption) {
	opts.requires = o
}

// WithRequire names paths, relative to root, under each of which EnsureWritten
// requires a file. A fetcher whose data falls into fixed sections names them,
// so that a section it stops writing fails the fetch: one section going
// missing still leaves the rest of the tree, which is all the default check
// asks for.
//
// A path can be any depth below root ("origin/mitre", or "9/definitions" built
// from a version the fetch saw), where WithIgnore matches only names directly
// under root. A directory requires a file anywhere beneath it, and a path that
// names a file requires that file. A path that is a symbolic link, or goes
// through one, holds nothing, since only root itself is followed. A path that
// is empty, is absolute or leaves root is an error whatever root holds, even
// under WithAllowEmpty. There are no patterns: a fetcher that needs every
// version to hold a section names each one. Like WithIgnore, the option states
// the whole set, and passing it again replaces it.
func WithRequire(paths ...string) EnsureOption {
	return requireOption(paths)
}

type allowEmptyOption bool

func (o allowEmptyOption) apply(opts *ensureOption) {
	opts.allowEmpty = bool(o)
}

// WithAllowEmpty lets EnsureWritten pass a root the fetch wrote nothing into.
// Something written is still held to WithRequire: what is allowed is a run
// that fetched nothing, not one that fetched part of what it should have.
//
// A fetch that wrote nothing has failed, so this is never a fetcher's default.
// It is for a run that is one part of a whole -- one shard of a list whose
// shards the caller merges and checks together -- where that part can rightly
// come to nothing.
func WithAllowEmpty(allow bool) EnsureOption {
	return allowEmptyOption(allow)
}

// EnsureWritten returns an error unless the fetch that just ran wrote into
// root: unless root holds a file outside what WithIgnore names (.git when the
// option is not given) and, with WithRequire, a file under each path that
// names.
//
// It is the end of a fetch as RemoveAll is the start. RemoveAll empties root
// but for what it keeps, so whatever else is there afterwards was written by
// the fetch -- though not all of it was fetched. What was kept, and a file
// written whatever the fetch got, would pass for output; WithIgnore names them.
//
// A fetch that decodes nothing -- because upstream changed the structure the
// fetcher decodes, say -- otherwise succeeds and leaves root, or a section of
// it, empty, and committing that deletes every file of it from the repository
// the tree is distributed as. Only the absence is checked: what each file
// holds, and whether as many were written as last time, is not.
func EnsureWritten(root string, opts ...EnsureOption) error {
	options := &ensureOption{
		ignores: []string{".git"},
	}

	for _, o := range opts {
		o.apply(options)
	}

	// A required path outside root is a mistake in the call, not in what the
	// fetch wrote, so it is an error before the tree is looked at -- even when
	// nothing was written and that is allowed.
	for _, p := range options.requires {
		if !filepath.IsLocal(p) {
			return errors.Errorf("unexpected required path. expected: a path under %q, actual: %q", root, p)
		}
	}

	// root is cleaned, as filepath.Join cleans it for every write under root:
	// resolved as given, a/../b is reached through a, which may not exist or
	// may link elsewhere.
	dir := filepath.Clean(root)
	switch ok, err := holdsFile(dir, ".", options.ignores); {
	case err != nil:
		return errors.Wrapf(err, "check %s", root)
	case !ok && options.allowEmpty:
		return nil
	case !ok:
		return errors.Errorf("no file written under %s", root)
	}

	missing := make([]string, 0, len(options.requires))
	for _, p := range options.requires {
		switch ok, err := holdsFile(dir, p, nil); {
		case err != nil:
			return errors.Wrapf(err, "check %s", filepath.Join(root, p))
		case !ok:
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		return errors.Errorf("no file written under %q in %s", missing, root)
	}

	return nil
}

// holdsFile reports whether rel, a local path under root, is a regular file or
// a directory with one anywhere beneath it, leaving out the entries directly
// under it that skips names. A path that does not exist holds nothing, and
// neither does a tree of empty directories: a fetcher that unpacks an archive
// or clones a repository can leave those behind without writing anything.
//
// root itself may be a symbolic link, as a --dir can be: RemoveAll and Write
// go through one, so the check follows it too. WalkDir would not, not even at
// its root, so it is resolved first. Nothing below root is followed, in rel or
// beneath it: a link is not a file the fetch wrote, whatever it points at, so
// a path that is one, or is reached through one, holds nothing.
func holdsFile(root, rel string, skips []string) (bool, error) {
	path, err := filepath.EvalSymlinks(root)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return false, nil
		}
		return false, errors.Wrapf(err, "resolve %s", root)
	}

	// WalkDir does not follow its root when that is a link, but the system
	// follows one in every element before it, so each is looked at on the way
	// down.
	for name := range strings.SplitSeq(filepath.Clean(rel), string(filepath.Separator)) {
		path = filepath.Join(path, name)
		switch fi, err := os.Lstat(path); {
		case errors.Is(err, fs.ErrNotExist):
			return false, nil
		case err != nil:
			return false, errors.Wrapf(err, "lstat %s", path)
		case fi.Mode()&fs.ModeSymlink != 0:
			return false, nil
		}
	}

	found := false
	if err := filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if filepath.Dir(p) == path && slices.Contains(skips, d.Name()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		if d.Type().IsRegular() {
			found = true
			return fs.SkipAll
		}

		return nil
	}); err != nil {
		return false, errors.Wrapf(err, "walk %s", path)
	}

	return found, nil
}

// Split divides the input string by delimiters in order from the front.
// The return value has n+1 elements exactly, where n is len(delimiters).
func Split(str string, delimiters ...string) ([]string, error) {
	splitted := make([]string, 0, len(delimiters)+1)
	for _, delimiter := range delimiters {
		lhs, rhs, ok := strings.Cut(str, delimiter)
		if !ok {
			return nil, errors.Errorf("delimiter: %q not found in %q", delimiter, str)
		}
		str = rhs
		splitted = append(splitted, lhs)
	}

	splitted = append(splitted, str)
	return splitted, nil
}
