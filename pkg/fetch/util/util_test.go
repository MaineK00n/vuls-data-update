package util_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
)

func TestUnique(t *testing.T) {
	type test[T comparable] struct {
		name string
		args []T
		want []T
	}
	tests := []test[int]{
		{
			name: "int",
			args: []int{1, 1, 2},
			want: []int{1, 2},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(tt.want, util.Unique(tt.args), cmpopts.SortSlices(func(i, j int) bool { return i < j })); diff != "" {
				t.Errorf("Unique(). (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestRemoveAll(t *testing.T) {
	type args struct {
		root string
		opts []util.RemoveOption
	}
	tests := []struct {
		name string
		args args
		// entries are created directly under root before the call; each is a
		// directory when it ends in "/" and a file otherwise. siblings are
		// created beside root the same way, and the call must leave them all.
		entries  []string
		siblings []string
		// missing leaves root uncreated, and file creates it as an empty file
		// rather than a directory.
		missing bool
		file    bool
		want    []string
		wantErr bool
	}{
		{
			name: "happy",
			args: args{
				root: "happy",
			},
			entries: []string{".git/", "test.json"},
			want:    []string{".git"},
		},
		{
			// As before a first fetch.
			name: "root that does not exist",
			args: args{
				root: "missing",
			},
			missing: true,
		},
		{
			// An empty root is the directory the call is made from.
			name: "empty root",
			args: args{
				root: "",
			},
			entries: []string{".git/", "test.json"},
			want:    []string{".git"},
		},
		{
			// root is cleaned as every write under it is: missing/../out is
			// out, though missing does not exist.
			name: "root that is not clean",
			args: args{
				root: "missing/../out",
			},
			entries: []string{".git/", "test.json"},
			want:    []string{".git"},
		},
		{
			// Unlike a missing root, one that cannot be read is an error, or
			// the run would go on over a tree that was never emptied.
			name: "root that is a file",
			args: args{
				root: "file",
			},
			file:    true,
			wantErr: true,
		},
		{
			// root is a path, not a pattern: out[1] must not reach out1.
			name: "root holding a character class",
			args: args{
				root: "out[1]",
			},
			entries:  []string{".git/", "test.json"},
			siblings: []string{"out1/", "out1/test.json"},
			want:     []string{".git"},
		},
		{
			name: "root holding a star",
			args: args{
				root: "out*",
			},
			entries:  []string{".git/", "test.json"},
			siblings: []string{"out-a/", "out-a/test.json"},
			want:     []string{".git"},
		},
		{
			name: "root holding an unclosed bracket",
			args: args{
				root: "out[",
			},
			entries: []string{".git/", "test.json"},
			want:    []string{".git"},
		},
		{
			// The option states the whole set, so .git has to be named to
			// survive alongside what the call adds.
			name: "keep",
			args: args{
				root: "keep",
				opts: []util.RemoveOption{util.WithKeep(".git", "raw")},
			},
			entries: []string{".git/", "raw/", "origin/", ".claude/", "test.json"},
			want:    []string{".git", "raw"},
		},
		{
			// Which is also what makes .git droppable, the one way to empty a
			// tree completely.
			name: "keep nothing",
			args: args{
				root: "nothing",
				opts: []util.RemoveOption{util.WithKeep()},
			},
			entries: []string{".git/", "raw/", "test.json"},
			want:    []string{},
		},
		{
			// Repeating the option replaces rather than accumulates.
			name: "last option wins",
			args: args{
				root: "last",
				opts: []util.RemoveOption{util.WithKeep(".git"), util.WithKeep("raw")},
			},
			entries: []string{".git/", "raw/", "test.json"},
			want:    []string{"raw"},
		},
		{
			// A kept name is the entry's own name, not a suffix of it: keeping
			// "raw" must not spare "rawdata".
			name: "keep is not a suffix match",
			args: args{
				root: "keep-exact",
				opts: []util.RemoveOption{util.WithKeep("raw")},
			},
			entries: []string{"raw/", "rawdata/", "vuls-data-raw/"},
			want:    []string{"raw"},
		},
		{
			// Same for the implicit .git.
			name: "git is not a suffix match",
			args: args{
				root: "git-exact",
			},
			entries: []string{".git/", "bare.git/"},
			want:    []string{".git"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// root is given relative to the directory the call is made from,
			// as a --dir typed on the command line is.
			parent := t.TempDir()
			t.Chdir(parent)

			d := filepath.Join(parent, tt.args.root)
			switch {
			case tt.missing:
				// Left uncreated.
			case tt.file:
				f, err := os.Create(d)
				if err != nil {
					t.Fatal("unexpected error:", err)
				}
				f.Close()
			default:
				if err := os.MkdirAll(d, 0750); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}

			for _, tree := range []struct {
				dir     string
				entries []string
			}{{dir: d, entries: tt.entries}, {dir: parent, entries: tt.siblings}} {
				for _, e := range tree.entries {
					if name, ok := strings.CutSuffix(e, "/"); ok {
						if err := os.Mkdir(filepath.Join(tree.dir, name), 0750); err != nil {
							t.Fatal("unexpected error:", err)
						}
						continue
					}
					f, err := os.Create(filepath.Join(tree.dir, e))
					if err != nil {
						t.Fatal("unexpected error:", err)
					}
					f.Close()
				}
			}

			if err := util.RemoveAll(tt.args.root, tt.args.opts...); (err != nil) != tt.wantErr {
				t.Errorf("RemoveAll() error = %v, wantErr %v", err, tt.wantErr)
			}

			for _, s := range tt.siblings {
				if _, err := os.Lstat(filepath.Join(parent, s)); err != nil {
					t.Errorf("RemoveAll() reached %s beside root. err: %v", s, err)
				}
			}

			if tt.missing || tt.wantErr {
				return
			}

			es, err := os.ReadDir(d)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			got := make([]string, 0, len(es))
			for _, e := range es {
				got = append(got, e.Name())
			}

			if diff := cmp.Diff(tt.want, got, cmpopts.SortSlices(func(x, y string) bool { return x < y })); diff != "" {
				t.Errorf("RemoveAll(). (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestMoveUnderRaw(t *testing.T) {
	tests := []struct {
		name  string
		names []string
		// files are created under dir, each holding its own path, and want
		// lists every file under dir after the call with what it holds; an
		// error case without want leaves the tree unchecked.
		files []string
		// link makes dir/raw a symbolic link to a directory beside dir that
		// holds a file, which the call must leave.
		link bool
		// locked are directories under dir taken write permission from once
		// files are made, so that moving one to another parent fails: Linux
		// asks for it to rewrite the directory's "..", unless the caller is
		// root.
		locked []string
		// noRaw requires that dir/raw not be there after the call, which want
		// cannot tell: an empty raw/ holds no file.
		noRaw   bool
		missing bool
		want    map[string]string
		wantErr bool
	}{
		{
			name:  "a tree at the top goes under raw/, which is made for it",
			names: []string{"2022"},
			files: []string{"2022/core/a.json", "2/b.json"},
			want:  map[string]string{"raw/2022/core/a.json": "2022/core/a.json", "2/b.json": "2/b.json"},
		},
		{
			// Which of the two is whole cannot be told, and the sweep after
			// would take away the one at the top.
			name:    "a tree at both places is an error, and nothing moves",
			names:   []string{"2022"},
			files:   []string{"2022/old.json", "raw/2022/new.json"},
			want:    map[string]string{"2022/old.json": "2022/old.json", "raw/2022/new.json": "raw/2022/new.json"},
			wantErr: true,
		},
		{
			name:  "each name is moved",
			names: []string{"8", "9"},
			files: []string{"8/a.json", "9/c.json", "raw/23/d.json"},
			want:  map[string]string{"raw/8/a.json": "8/a.json", "raw/9/c.json": "9/c.json", "raw/23/d.json": "raw/23/d.json"},
		},
		{
			name:    "a tree at both places keeps the others from moving too",
			names:   []string{"8", "9"},
			files:   []string{"8/a.json", "9/c.json", "raw/9/b.json"},
			want:    map[string]string{"8/a.json": "8/a.json", "9/c.json": "9/c.json", "raw/9/b.json": "raw/9/b.json"},
			wantErr: true,
		},
		{
			// The extractor would read a raw/ left behind, empty, in place of
			// the trees at the top.
			name:    "a move that fails puts back the ones before it, and takes away the raw/ made for them",
			names:   []string{"8", "9"},
			files:   []string{"8/a.json", "9/c.json"},
			locked:  []string{"9"},
			want:    map[string]string{"8/a.json": "8/a.json", "9/c.json": "9/c.json"},
			noRaw:   true,
			wantErr: true,
		},
		{
			name:    "a move that fails leaves a raw/ that was there",
			names:   []string{"8", "9"},
			files:   []string{"8/a.json", "9/c.json", "raw/23/d.json"},
			locked:  []string{"9"},
			want:    map[string]string{"8/a.json": "8/a.json", "9/c.json": "9/c.json", "raw/23/d.json": "raw/23/d.json"},
			wantErr: true,
		},
		{
			name:  "a name given twice",
			names: []string{"8", "8"},
			files: []string{"8/a.json"},
			want:  map[string]string{"raw/8/a.json": "8/a.json"},
		},
		{
			name:  "a name that is nowhere makes no raw/",
			names: []string{"8"},
			files: []string{"23/a.json"},
			want:  map[string]string{"23/a.json": "23/a.json"},
			noRaw: true,
		},
		{
			name:    "a dir that does not exist",
			names:   []string{"2022"},
			missing: true,
		},
		{
			name:    "raw that is a symbolic link",
			names:   []string{"2022"},
			files:   []string{"2022/a.json"},
			link:    true,
			wantErr: true,
		},
		{
			name:    "raw that is a file",
			names:   []string{"2022"},
			files:   []string{"raw", "2022/a.json"},
			wantErr: true,
		},
		{
			name:    "a name outside the directory",
			names:   []string{"../2022"},
			wantErr: true,
		},
		{
			name:    "a name below the top",
			names:   []string{"a/2022"},
			wantErr: true,
		},
		{
			name:    "raw itself",
			names:   []string{"raw"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.locked != nil && (runtime.GOOS != "linux" || os.Geteuid() == 0) {
				t.Skip("a directory without write permission is refused a move to another parent only on Linux, and not to root")
			}

			parent := t.TempDir()
			dir := filepath.Join(parent, "repository")
			if !tt.missing {
				if err := os.Mkdir(dir, 0750); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}
			for _, f := range tt.files {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0750); err != nil {
					t.Fatal("unexpected error:", err)
				}
				if err := os.WriteFile(filepath.Join(dir, f), []byte(f), 0640); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}
			for _, l := range tt.locked {
				p := filepath.Join(dir, l)
				if err := os.Chmod(p, 0550); err != nil {
					t.Fatal("unexpected error:", err)
				}
				// Before the cleanup of t.TempDir, which cannot remove what
				// the directory holds without write permission on it.
				t.Cleanup(func() {
					if err := os.Chmod(p, 0750); err != nil {
						t.Error("unexpected error:", err)
					}
				})
			}
			target := filepath.Join(parent, "target")
			if tt.link {
				if err := os.MkdirAll(filepath.Join(target, "2024"), 0750); err != nil {
					t.Fatal("unexpected error:", err)
				}
				if err := os.WriteFile(filepath.Join(target, "2024", "a.json"), []byte("target"), 0640); err != nil {
					t.Fatal("unexpected error:", err)
				}
				if err := os.Symlink(target, filepath.Join(dir, "raw")); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}

			if err := util.MoveUnderRaw(dir, tt.names...); (err != nil) != tt.wantErr {
				t.Errorf("MoveUnderRaw() error = %v, wantErr %v", err, tt.wantErr)
			}

			if tt.link {
				if _, err := os.Stat(filepath.Join(target, "2024", "a.json")); err != nil {
					t.Errorf("MoveUnderRaw() reached through raw/ to %s. err: %v", target, err)
				}
				if _, err := os.Stat(filepath.Join(target, "2022")); err == nil {
					t.Errorf("MoveUnderRaw() moved 2022/ through raw/ to %s", target)
				}
			}
			if tt.missing {
				if _, err := os.Lstat(dir); err == nil {
					t.Errorf("MoveUnderRaw() made %s", dir)
				}
				return
			}
			if tt.noRaw {
				if _, err := os.Lstat(filepath.Join(dir, "raw")); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("MoveUnderRaw() left %s. err: %v", filepath.Join(dir, "raw"), err)
				}
			}
			if tt.want == nil {
				return
			}

			got := make(map[string]string)
			if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				bs, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				rel, err := filepath.Rel(dir, path)
				if err != nil {
					return err
				}
				got[filepath.ToSlash(rel)] = string(bs)
				return nil
			}); err != nil {
				t.Fatal("unexpected error:", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("MoveUnderRaw(). (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestEnsureWritten(t *testing.T) {
	type args struct {
		root string
		opts []util.EnsureOption
	}
	tests := []struct {
		name string
		args args
		// entries are created under root before the call, with their parents;
		// each is a directory when it ends in "/" and a file otherwise. A case
		// with no entries leaves root itself uncreated.
		entries []string
		// link makes root a symbolic link to the directory the entries are
		// created in, as a --dir given as a link is.
		link bool
		// links are names under root made symbolic links to a directory
		// outside root, which holds outside, created like entries.
		links   []string
		outside []string
		// through is made a symbolic link beside root, to the directory of the
		// same name in outside, for a root that reaches outside through it.
		through string
		wantErr bool
	}{
		{
			name: "happy",
			args: args{
				root: "happy",
			},
			entries: []string{".git/", ".git/HEAD", "2024/CVE-2024-0001.json"},
		},
		{
			// RemoveAll and util.Write go through a root that is a link, so the
			// check has to see the tree it points at too.
			name: "root is a symbolic link",
			args: args{
				root: "link",
				opts: []util.EnsureOption{util.WithRequire("2024")},
			},
			entries: []string{".git/", ".git/HEAD", "2024/CVE-2024-0001.json"},
			link:    true,
		},
		{
			name: "root is a symbolic link to nothing",
			args: args{
				root: "dangling",
			},
			link:    true,
			wantErr: true,
		},
		{
			// Only root itself is followed. A link below it is not a file the
			// fetch wrote, whatever it points at.
			name: "a link under root is not output",
			args: args{
				root: "link-below",
			},
			entries: []string{".git/", ".git/HEAD"},
			links:   []string{"2024"},
			outside: []string{"CVE-2024-0001.json"},
			wantErr: true,
		},
		{
			// .git is history, not output: a tree holding only it was left
			// as RemoveAll found it.
			name: "only .git",
			args: args{
				root: "only-git",
			},
			entries: []string{".git/", ".git/HEAD"},
			wantErr: true,
		},
		{
			name: "root missing",
			args: args{
				root: "missing",
			},
			wantErr: true,
		},
		{
			// root is cleaned as every write under it is, for the required
			// paths too: missing/../out is out, though missing does not exist.
			name: "root that is not clean",
			args: args{
				root: "missing/../out",
				opts: []util.EnsureOption{util.WithRequire("2024")},
			},
			entries: []string{".git/", ".git/HEAD", "2024/CVE-2024-0001.json"},
		},
		{
			// Resolved as given, link/../out is outside/out, which holds a
			// file. Cleaned, it is out, where nothing was written.
			name: "root that is not clean, through a link",
			args: args{
				root: "link/../out",
			},
			through: "link",
			outside: []string{"link/", "out/2024/CVE-2024-0001.json"},
			wantErr: true,
		},
		{
			// Resolved as given, link/../out/2024 is outside/out/2024, which
			// holds a file. Cleaned, it is out/2024, which was not written.
			name: "required path under a root that is not clean, through a link",
			args: args{
				root: "link/../out",
				opts: []util.EnsureOption{util.WithRequire("2024")},
			},
			entries: []string{".git/", ".git/HEAD", "2025/CVE-2025-0001.json"},
			through: "link",
			outside: []string{"link/", "out/2024/CVE-2024-0001.json"},
			wantErr: true,
		},
		{
			// A directory is not a file: unpacking or cloning can leave empty
			// ones behind without writing anything.
			name: "empty directories only",
			args: args{
				root: "empty-dirs",
			},
			entries: []string{"2024/", "2025/nested/"},
			wantErr: true,
		},
		{
			// What RemoveAll kept is no more output than .git is.
			name: "kept tree ignored",
			args: args{
				root: "ignore-kept",
				opts: []util.EnsureOption{util.WithIgnore(".git", "raw")},
			},
			entries: []string{".git/", ".git/HEAD", "raw/", "raw/advisory.json"},
			wantErr: true,
		},
		{
			// Nor is a file written whatever the fetch got.
			name: "readme ignored",
			args: args{
				root: "ignore-readme",
				opts: []util.EnsureOption{util.WithIgnore(".git", "README.md")},
			},
			entries: []string{".git/", ".git/HEAD", "README.md"},
			wantErr: true,
		},
		{
			// As in WithKeep, an ignored name is the entry's own name directly
			// under root: "rawdata" and a nested "raw" are output.
			name: "ignore is matched by name directly under root",
			args: args{
				root: "ignore-exact",
				opts: []util.EnsureOption{util.WithIgnore(".git", "raw")},
			},
			entries: []string{"raw/", "raw/advisory.json", "rawdata/", "nested/raw/advisory.json"},
		},
		{
			// The option states the whole set, so .git counts unless named.
			name: "ignore replaces the default",
			args: args{
				root: "ignore-replaces",
				opts: []util.EnsureOption{util.WithIgnore("README.md")},
			},
			entries: []string{".git/", ".git/HEAD"},
		},
		{
			name: "required sections written",
			args: args{
				root: "required",
				opts: []util.EnsureOption{util.WithRequire("weakness", "category", "view")},
			},
			entries: []string{"weakness/79.json", "category/1027.json", "view/1026.json"},
		},
		{
			// The default check passes on the other sections; only naming the
			// section catches the one that stopped being written.
			name: "required section missing",
			args: args{
				root: "required-missing",
				opts: []util.EnsureOption{util.WithRequire("weakness", "category", "view")},
			},
			entries: []string{"weakness/79.json", "view/1026.json"},
			wantErr: true,
		},
		{
			name: "required section empty",
			args: args{
				root: "required-empty",
				opts: []util.EnsureOption{util.WithRequire("weakness", "category", "view")},
			},
			entries: []string{"weakness/79.json", "category/", "view/1026.json"},
			wantErr: true,
		},
		{
			name: "required path nested and a file",
			args: args{
				root: "required-nested",
				opts: []util.EnsureOption{util.WithRequire(filepath.Join("9", "definitions"), "repository-to-cpe.json")},
			},
			entries: []string{"9/definitions/definition.json", "repository-to-cpe.json"},
		},
		{
			name: "required path outside root",
			args: args{
				root: "required-outside",
				opts: []util.EnsureOption{util.WithRequire(filepath.Join("..", "outside"))},
			},
			entries: []string{"weakness/79.json"},
			wantErr: true,
		},
		{
			// A required section is no exception: a link would let files
			// outside root stand in for it.
			name: "required section is a symbolic link",
			args: args{
				root: "required-link",
				opts: []util.EnsureOption{util.WithRequire("origin")},
			},
			entries: []string{"weakness/79.json"},
			links:   []string{"origin"},
			outside: []string{"advisory.json"},
			wantErr: true,
		},
		{
			// Nor is a directory on the way to one, which the system follows
			// even where the last element is not.
			name: "required path through a linked directory",
			args: args{
				root: "required-link-parent",
				opts: []util.EnsureOption{util.WithRequire(filepath.Join("9", "definitions"))},
			},
			entries: []string{"repository-to-cpe.json"},
			links:   []string{"9"},
			outside: []string{"definitions/definition.json"},
			wantErr: true,
		},
		{
			// A run that is one part of a whole can rightly fetch nothing.
			name: "empty allowed",
			args: args{
				root: "allow-empty",
				opts: []util.EnsureOption{util.WithAllowEmpty(true)},
			},
			entries: []string{".git/", ".git/HEAD"},
		},
		{
			name: "empty allowed, root missing",
			args: args{
				root: "allow-empty-missing",
				opts: []util.EnsureOption{util.WithAllowEmpty(true)},
			},
		},
		{
			// Nothing written passes whatever sections are required...
			name: "empty allowed over required sections",
			args: args{
				root: "allow-empty-required",
				opts: []util.EnsureOption{util.WithAllowEmpty(true), util.WithRequire("weakness", "category", "view")},
			},
			entries: []string{".git/", ".git/HEAD"},
		},
		{
			// ...but something written is held to them: fetching part of what
			// should have been fetched is not fetching nothing.
			name: "empty allowed, required section missing",
			args: args{
				root: "allow-empty-partial",
				opts: []util.EnsureOption{util.WithAllowEmpty(true), util.WithRequire("weakness", "category", "view")},
			},
			entries: []string{"weakness/79.json", "view/1026.json"},
			wantErr: true,
		},
		{
			// A required path outside root is a mistake in the call, so
			// allowing nothing written does not let it pass.
			name: "empty allowed, required path outside root",
			args: args{
				root: "allow-empty-outside",
				opts: []util.EnsureOption{util.WithAllowEmpty(true), util.WithRequire(filepath.Join("..", "outside"))},
			},
			entries: []string{".git/", ".git/HEAD"},
			wantErr: true,
		},
		{
			name: "empty not allowed",
			args: args{
				root: "disallow-empty",
				opts: []util.EnsureOption{util.WithAllowEmpty(false)},
			},
			entries: []string{".git/", ".git/HEAD"},
			wantErr: true,
		},
		{
			// Repeating the option replaces rather than accumulates.
			name: "last require wins",
			args: args{
				root: "required-last",
				opts: []util.EnsureOption{util.WithRequire("category"), util.WithRequire("weakness")},
			},
			entries: []string{"weakness/79.json"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// root is given relative to the directory the call is made from,
			// as a --dir typed on the command line is.
			parent := t.TempDir()
			t.Chdir(parent)

			d := filepath.Join(parent, tt.args.root)
			root := tt.args.root
			if tt.link {
				root = filepath.Join(t.TempDir(), "link")
				if err := os.Symlink(d, root); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}

			outside := filepath.Join(t.TempDir(), "outside")
			for _, tree := range []struct {
				dir     string
				entries []string
			}{{dir: d, entries: tt.entries}, {dir: outside, entries: tt.outside}} {
				for _, e := range tree.entries {
					if name, ok := strings.CutSuffix(e, "/"); ok {
						if err := os.MkdirAll(filepath.Join(tree.dir, name), 0750); err != nil {
							t.Fatal("unexpected error:", err)
						}
						continue
					}
					if err := os.MkdirAll(filepath.Dir(filepath.Join(tree.dir, e)), 0750); err != nil {
						t.Fatal("unexpected error:", err)
					}
					f, err := os.Create(filepath.Join(tree.dir, e))
					if err != nil {
						t.Fatal("unexpected error:", err)
					}
					f.Close()
				}
			}
			for _, l := range tt.links {
				if err := os.Symlink(outside, filepath.Join(d, l)); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}
			if tt.through != "" {
				if err := os.Symlink(filepath.Join(outside, tt.through), filepath.Join(parent, tt.through)); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}

			if err := util.EnsureWritten(root, tt.args.opts...); (err != nil) != tt.wantErr {
				t.Errorf("EnsureWritten() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestSplit(t *testing.T) {
	type args struct {
		str        string
		delimiters []string
	}
	tests := []struct {
		name    string
		args    args
		want    []string
		wantErr bool
	}{
		{
			name: "",
			args: args{
				str:        "a-b-c",
				delimiters: []string{"-"},
			},
			want: []string{"a", "b-c"},
		},
		{
			name: "",
			args: args{
				str:        "a-b:c",
				delimiters: []string{"-", ":"},
			},
			want: []string{"a", "b", "c"},
		},
		{
			name: "",
			args: args{
				str:        "a-b:c",
				delimiters: []string{":", "-"},
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := util.Split(tt.args.str, tt.args.delimiters...)
			if (err != nil) != tt.wantErr {
				t.Errorf("Split() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if diff := cmp.Diff(tt.want, got, cmpopts.SortSlices(func(i, j int) bool { return i < j })); diff != "" {
				t.Errorf("Split(). (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestWrite(t *testing.T) {
	type content struct {
		Message string `json:"message,omitempty"`
	}
	type args struct {
		path    string
		content any
		opts    []util.WriteOption
	}
	tests := []struct {
		name    string
		args    args
		want    []byte
		wantErr bool
	}{
		{
			name: "happy",
			args: args{
				path:    "test.json",
				content: content{Message: "hello"},
			},
			want: []byte("{\n\t\"message\": \"hello\"\n}"),
		},
		{
			name: "invalid utf-8",
			args: args{
				path:    "test.json",
				content: content{Message: string([]byte{0x66, 0xfc, 0x72})},
			},
			want:    []byte{},
			wantErr: true,
		},
		{
			name: "allow invalid utf-8",
			args: args{
				path:    "test.json",
				content: content{Message: string([]byte{0x66, 0xfc, 0x72})},
				opts:    []util.WriteOption{util.WithAllowInvalidUTF8(true)},
			},
			want: fmt.Appendf(nil, "{\n\t\"message\": \"%s\"\n}", string([]byte{0x66, 0xef, 0xbf, 0xbd, 0x72})),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), tt.args.path)
			if err := util.Write(path, tt.args.content, tt.args.opts...); (err != nil) != tt.wantErr {
				t.Errorf("Write() error = %v, wantErr %v", err, tt.wantErr)
			}
			got, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("Write(). (-expected +got):\n%s", diff)
			}
		})
	}
}
