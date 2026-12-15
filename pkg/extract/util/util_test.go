package util_test

import (
	"encoding/json/v2"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	microsoftkbTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb"
	microsoftkbUpdateTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb/update"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/util"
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
			// README.md is no longer spared. The two extractors that publish
			// one write it immediately after this call, so keeping it only ever
			// preserved a copy about to be overwritten.
			name: "happy",
			args: args{
				root: "happy",
			},
			entries: []string{".git/", "README.md", "test.json"},
			want:    []string{".git"},
		},
		{
			// As before a first extract.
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
				opts: []util.RemoveOption{util.WithKeep(".git", "README.md")},
			},
			entries: []string{".git/", "README.md", "data/", "test.json"},
			want:    []string{".git", "README.md"},
		},
		{
			// Which is also what makes .git droppable, the one way to empty a
			// tree completely.
			name: "keep nothing",
			args: args{
				root: "nothing",
				opts: []util.RemoveOption{util.WithKeep()},
			},
			entries: []string{".git/", "README.md", "data/", "test.json"},
			want:    []string{},
		},
		{
			// Repeating the option replaces rather than accumulates.
			name: "last option wins",
			args: args{
				root: "last",
				opts: []util.RemoveOption{util.WithKeep(".git"), util.WithKeep("README.md")},
			},
			entries: []string{".git/", "README.md", "test.json"},
			want:    []string{"README.md"},
		},
		{
			// A kept name is the entry's own name, not a suffix of it: keeping
			// "README.md" must not spare "OLD-README.md", nor ".git" spare
			// "bare.git".
			name: "keeps are not suffix matches",
			args: args{
				root: "exact",
				opts: []util.RemoveOption{util.WithKeep(".git", "README.md")},
			},
			entries: []string{".git/", "bare.git/", "README.md", "OLD-README.md"},
			want:    []string{".git", "README.md"},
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

func TestRawDir(t *testing.T) {
	tests := []struct {
		name string
		// entries are created under the repository root before the call; each
		// is a directory when it ends in "/" and a file otherwise.
		entries []string
		// missing leaves the repository root uncreated.
		missing bool
		// link makes raw a symbolic link to a directory beside the repository
		// root that holds data.
		link bool
		// want is relative to the repository root.
		want    string
		wantErr bool
	}{
		{
			name:    "raw",
			entries: []string{".git/", "README.md", "origin/", "origin/a.html", "raw/", "raw/a.json"},
			want:    "raw",
		},
		{
			// A repository written before the fetchers wrote under raw/.
			name:    "no raw",
			entries: []string{".git/", "2025/", "2025/a.json"},
			want:    ".",
		},
		{
			// The walk of root that follows is what fails, as it did before.
			name:    "root that does not exist",
			missing: true,
			want:    ".",
		},
		{
			// Falling back to root would read the repository around raw.
			name:    "raw that is a file",
			entries: []string{"raw"},
			wantErr: true,
		},
		{
			// filepath.WalkDir does not follow a link at its root, so the
			// repository would be read as holding nothing.
			name:    "raw that is a link to a directory",
			entries: []string{".git/"},
			link:    true,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parent := t.TempDir()
			root := filepath.Join(parent, "repository")
			if !tt.missing {
				if err := os.Mkdir(root, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, e := range tt.entries {
				p := filepath.Join(root, e)
				if strings.HasSuffix(e, "/") {
					if err := os.MkdirAll(p, 0o755); err != nil {
						t.Fatal(err)
					}
					continue
				}
				if err := os.WriteFile(p, nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tt.link {
				target := filepath.Join(parent, "target")
				if err := os.MkdirAll(filepath.Join(target, "2025"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(target, "2025", "a.json"), nil, 0o644); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, filepath.Join(root, "raw")); err != nil {
					t.Fatal(err)
				}
			}

			got, err := util.RawDir(root)
			if (err != nil) != tt.wantErr {
				t.Errorf("RawDir() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if tt.wantErr {
				return
			}
			if want := filepath.Join(root, tt.want); got != want {
				t.Errorf("RawDir() = %q, want %q", got, want)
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
	tests := []struct {
		name     string
		content  any
		doSort   bool
		want     any
		hasError bool
	}{
		{
			name: "microsoftkb.KB",
			content: microsoftkbTypes.KB{
				KBID: "5070881",
				Updates: []microsoftkbUpdateTypes.Update{
					{UpdateID: "bbb"},
					{UpdateID: "aaa"},
				},
				DataSource: sourceTypes.Source{
					ID:   "microsoft-wsusscn2",
					Raws: []string{"c.json", "a.json", "b.json"},
				},
			},
			doSort: true,
			want: microsoftkbTypes.KB{
				KBID: "5070881",
				Updates: []microsoftkbUpdateTypes.Update{
					{UpdateID: "aaa"},
					{UpdateID: "bbb"},
				},
				DataSource: sourceTypes.Source{
					ID:   "microsoft-wsusscn2",
					Raws: []string{"a.json", "b.json", "c.json"},
				},
			},
		},
		{
			name: "pointer type with doSort errors",
			content: &microsoftkbTypes.KB{
				KBID: "5070881",
				Updates: []microsoftkbUpdateTypes.Update{
					{UpdateID: "bbb"},
					{UpdateID: "aaa"},
				},
				DataSource: sourceTypes.Source{
					ID:   "microsoft-wsusscn2",
					Raws: []string{"c.json", "a.json", "b.json"},
				},
			},
			doSort:   true,
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "out.json")
			err := util.Write(path, tt.content, tt.doSort)
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred; it must not have left an artifact behind
				if _, statErr := os.Stat(path); statErr == nil {
					t.Errorf("Write() returned an error but left a file at %s", path)
				}
				return
			default:
				f, err := os.Open(path)
				if err != nil {
					t.Fatal("unexpected error:", err)
				}
				defer f.Close()

				got := reflect.New(reflect.TypeOf(tt.want)).Interface()
				if err := json.UnmarshalRead(f, got); err != nil {
					t.Fatal("unexpected error:", err)
				}

				if diff := cmp.Diff(tt.want, reflect.ValueOf(got).Elem().Interface()); diff != "" {
					t.Errorf("Write(). (-expected +got):\n%s", diff)
				}
			}
		})
	}
}
