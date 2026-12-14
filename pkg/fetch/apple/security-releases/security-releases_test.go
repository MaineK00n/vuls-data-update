package securityreleases_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	securityreleases "github.com/MaineK00n/vuls-data-update/pkg/fetch/apple/security-releases"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		hasError bool
	}{
		{
			name: "happy",
		},
		{
			// a release page that responds 404 but is not a legacy HT or TA article
			name:     "unexpected_notfound",
			hasError: true,
		},
		{
			// a release link to a host that is neither support.apple.com nor a retired one
			name:     "unexpected_host",
			hasError: true,
		},
		{
			// an index page that lists no releases
			name:     "unexpected_empty_list",
			hasError: true,
		},
		{
			// an advisory page that holds a table
			name:     "unexpected_table",
			hasError: true,
		},
		{
			// a 6-deep chain of archive pages each linking the next
			name:     "unexpected_deep_crawl",
			hasError: true,
		},
		{
			// an index page whose navigation lists no archive pages
			name:     "unexpected_no_archives",
			hasError: true,
		},
		{
			// an archive list item that links back to its own list page
			name:     "unexpected_self_link",
			hasError: true,
		},
		{
			// an archive page that the index links to and that responds 404
			name:     "unexpected_list_status",
			hasError: true,
		},
		{
			// an index page with a second release table that has no rows
			name:     "unexpected_list_table_no_rows",
			hasError: true,
		},
		{
			// an index page with a second release table whose second column is named for something else
			name:     "unexpected_list_table_headers",
			hasError: true,
		},
		{
			// an index page with a second release table that has a fourth column
			name:     "unexpected_list_table_columns",
			hasError: true,
		},
		{
			// a row of the index page's release table with a cell missing
			name:     "unexpected_list_table_cells",
			hasError: true,
		},
		{
			// an archive link to a host that is neither support.apple.com nor a retired one
			name:     "unexpected_archive_host",
			hasError: true,
		},
		{
			// an advisory page whose content is not under div#sections
			name:     "unexpected_no_content_root",
			hasError: true,
		},
		{
			// an advisory page that holds a title and no sections
			name:     "unexpected_no_sections",
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasPrefix(r.URL.Path, "/en-us/"):
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", tt.name, "en-us", path.Base(r.URL.Path)))
				case r.URL.Path == "/kb/HT201222":
					http.Redirect(w, r, "/en-us/100100", http.StatusFound)
				case strings.HasPrefix(r.URL.Path, "/kb/"):
					if _, err := os.Stat(filepath.Join("testdata", "fixtures", tt.name, "en-us", path.Base(r.URL.Path))); err != nil {
						http.NotFound(w, r)
						return
					}
					http.Redirect(w, r, path.Join("/en-us", path.Base(r.URL.Path)), http.StatusFound)
				default:
					http.NotFound(w, r)
				}
			}))

			dir := t.TempDir()
			err := securityreleases.Fetch(securityreleases.WithHTTPClient(ts.Client()), securityreleases.WithDir(dir), securityreleases.WithRetry(0), securityreleases.WithConcurrency(2), securityreleases.WithWait(0))
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred, test passed
				return
			default:
				if err := utiltest.Diff(filepath.Join("testdata", "golden", tt.name), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}
