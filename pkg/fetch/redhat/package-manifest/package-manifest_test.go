package packagemanifest_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	packageManifest "github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/package-manifest"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		dir      string // the tree the run starts in: the pages put in origin/, and what the last run left
		golden   string
		wantErr  string
		hasError bool
	}{
		{
			// The tables are read from the pages put in origin/, which is
			// left as it is, and the rest of the tree is rebuilt: a table no
			// page holds any more goes, and the README is written again.
			// RHEL 8 and 9 publish the manifest as one page, built with
			// DocBook, where a table is named by the anchor of its title.
			// RHEL 10 publishes a page for each repository, built with
			// DITA-OT, where it is named by the ids of its header cells.
			name:   "happy",
			dir:    filepath.Join("testdata", "fixtures", "happy"),
			golden: filepath.Join("testdata", "golden", "happy"),
		},
		{
			// A saved page may write the anchors of RHEL 9's titles out as
			// URLs, and the tables are named by their fragments all the same.
			name:   "anchor-url",
			dir:    filepath.Join("testdata", "fixtures", "anchor-url"),
			golden: filepath.Join("testdata", "golden", "anchor-url"),
		},
		{
			// No page has been put in origin/, and the error says how to put
			// them there.
			name:     "no-origin",
			wantErr:  "no page in",
			hasError: true,
		},
		{
			// What the URL of RHEL 10's single page now redirects to: the top
			// of the RHEL 10 documentation, which has no canonical link.
			name:     "landing",
			dir:      filepath.Join("testdata", "fixtures", "landing"),
			wantErr:  "unexpected number of canonical links",
			hasError: true,
		},
		{
			// A canonical link whose path climbs out of the documentation
			// names no page of the manifest.
			name:     "canonical-link",
			dir:      filepath.Join("testdata", "fixtures", "canonical-link"),
			wantErr:  "unexpected canonical link",
			hasError: true,
		},
		{
			// RHEL 10's BaseOS page, put at the top of origin/ rather than at
			// the path of its URL, would be read as a page of a release named
			// plan-baseos.html. The error names the path.
			name:     "misplaced",
			dir:      filepath.Join("testdata", "fixtures", "misplaced"),
			wantErr:  `unexpected path of the page. expected: "origin/10/plan-baseos.html", actual: "origin/plan-baseos.html"`,
			hasError: true,
		},
		{
			name:     "no-article",
			dir:      filepath.Join("testdata", "fixtures", "no-article"),
			wantErr:  "unexpected article element",
			hasError: true,
		},
		{
			name:     "two-articles",
			dir:      filepath.Join("testdata", "fixtures", "two-articles"),
			wantErr:  "unexpected article element",
			hasError: true,
		},
		{
			// The page that lists RHEL 10's repository pages holds no table
			// of its own.
			name:     "no-table",
			dir:      filepath.Join("testdata", "fixtures", "no-table"),
			wantErr:  "page: 10/plan-repositories.html: no table found",
			hasError: true,
		},
		{
			// RHEL 9's manifest moved to a page for each repository, with its
			// single page kept: both hold the table of BaseOS.
			name:     "duplicate",
			dir:      filepath.Join("testdata", "fixtures", "duplicate"),
			wantErr:  "duplicate table",
			hasError: true,
		},
		{
			// RHEL 10's BaseOS page, put in origin/ as .htm, would not be
			// read.
			name:     "not-html",
			dir:      filepath.Join("testdata", "fixtures", "not-html"),
			wantErr:  "expected: a page, as a .html file",
			hasError: true,
		},
		{
			// A reference names a file in the directory of its release, and
			// one with a path in it would name another.
			name:     "reference-path",
			dir:      filepath.Join("testdata", "fixtures", "reference-path"),
			wantErr:  "unexpected reference",
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.dir != "" {
				if err := os.CopyFS(dir, os.DirFS(tt.dir)); err != nil {
					t.Fatalf("copy %s: %v", tt.dir, err)
				}
			}

			err := packageManifest.Fetch(packageManifest.WithDir(dir))
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("Fetch() error = %v, want it to contain %q", err, tt.wantErr)
			}
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred, test passed
				return
			default:
				if err := utiltest.Diff(tt.golden, dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

// TestFetch_failedRun checks that a run that fails leaves the tree as it was.
func TestFetch_failedRun(t *testing.T) {
	tests := []struct {
		name    string
		dir     string // the tree the last run left
		pages   string // a tree of pages put in origin/ since, over any at the same path
		wantErr string
	}{
		{
			// RHEL 10's BaseOS page, saved again, with a table the fetch does
			// not know.
			name:    "bad-header",
			dir:     filepath.Join("testdata", "golden", "happy"),
			pages:   filepath.Join("testdata", "fixtures", "failed-run", "bad-header"),
			wantErr: "unexpected first header",
		},
		{
			// A new page that holds a table a page put before holds.
			name:    "duplicate",
			dir:     filepath.Join("testdata", "golden", "happy"),
			pages:   filepath.Join("testdata", "fixtures", "failed-run", "duplicate"),
			wantErr: "duplicate table",
		},
		{
			// The pages hold no module table any more, which EnsureWritten
			// would only find with the tree cleaned.
			name:    "no-module",
			dir:     filepath.Join("testdata", "fixtures", "failed-run", "no-module"),
			wantErr: "unexpected tables",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// want is the tree the run starts in, which it has to leave as
			// it is.
			want, dir := t.TempDir(), t.TempDir()
			for _, d := range []string{want, dir} {
				for _, src := range []string{tt.dir, tt.pages} {
					if src == "" {
						continue
					}
					if err := overlay(d, src); err != nil {
						t.Fatalf("overlay %s on %s: %v", src, d, err)
					}
				}
			}

			err := packageManifest.Fetch(packageManifest.WithDir(dir))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("Fetch() error = %v, want it to contain %q", err, tt.wantErr)
			}
			if err := utiltest.Diff(want, dir); err != nil {
				t.Error("unexpected error:", err)
			}
		})
	}
}

// overlay copies the files of the tree at src into dst, over any at the same
// path.
func overlay(dst, src string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		bs, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(dst, filepath.Dir(rel)), 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), bs, 0o644)
	})
}
