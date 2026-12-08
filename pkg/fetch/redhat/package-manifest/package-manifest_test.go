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
		mkdir    string // a directory the run starts with, which git cannot carry empty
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
			// RHEL 10's CRB page carries some of the site around the
			// document: a script that holds an <article> element as text,
			// and a table of its own, neither of which is part of it.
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
			wantErr:  `/origin. The pages are not fetched: save each page of the manifest from a browser, and put it in origin/ as saved, at the path of its URL under https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/ with ".html" added, e.g. origin/10/plan-baseos.html for https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-baseos. Or copy origin/ from where the pages are kept, such as the raw repository. Then run the fetch again`,
			hasError: true,
		},
		{
			// origin/ is there, with no page in it.
			name:     "empty-origin",
			mkdir:    filepath.Join("origin", "10"),
			wantErr:  `/origin. The pages are not fetched: save each page of the manifest from a browser, and put it in origin/ as saved, at the path of its URL under https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/ with ".html" added, e.g. origin/10/plan-baseos.html for https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-baseos. Or copy origin/ from where the pages are kept, such as the raw repository. Then run the fetch again`,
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
			wantErr:  "unexpected number of article elements. expected: 1, actual: 0",
			hasError: true,
		},
		{
			name:     "two-articles",
			dir:      filepath.Join("testdata", "fixtures", "two-articles"),
			wantErr:  "unexpected number of article elements. expected: 1, actual: 2",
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
			// A table of RHEL 9's with no title before it in the <article>.
			// The site around the document has one, which names no table.
			name:     "no-title",
			dir:      filepath.Join("testdata", "fixtures", "no-title"),
			wantErr:  "find reference: no title found",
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
			if tt.mkdir != "" {
				if err := os.MkdirAll(filepath.Join(dir, tt.mkdir), 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", tt.mkdir, err)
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

// TestFetch_linkedOrigin checks that an origin/ that is a link is refused,
// and the tree left as it was. The cleanup keeps origin/ by its name, so it
// would remove the pages a link points to elsewhere under the output
// directory, after they were read, and the run would pass.
func TestFetch_linkedOrigin(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(filepath.Join(dir, "saved"), os.DirFS(filepath.Join("testdata", "fixtures", "happy", "origin"))); err != nil {
		t.Fatalf("copy the pages: %v", err)
	}
	if err := os.Symlink("saved", filepath.Join(dir, "origin")); err != nil {
		t.Fatalf("link origin/: %v", err)
	}

	err := packageManifest.Fetch(packageManifest.WithDir(dir))
	if err == nil || !strings.Contains(err.Error(), "unexpected origin/. expected: a directory, actual: a link") {
		t.Errorf("Fetch() error = %v, want it to contain %q", err, "unexpected origin/. expected: a directory, actual: a link")
	}

	if target, err := os.Readlink(filepath.Join(dir, "origin")); err != nil || target != "saved" {
		t.Errorf("origin/ after the run: a link to %q, %v. want a link to %q", target, err, "saved")
	}
	if err := utiltest.Diff(filepath.Join("testdata", "fixtures", "happy", "origin"), filepath.Join(dir, "saved")); err != nil {
		t.Error("unexpected error:", err)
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
