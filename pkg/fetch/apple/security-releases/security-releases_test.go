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
		name string
		// status serves the named page of the fixture whole, with a status
		// code instead of 200.
		status   map[string]int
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
			status:   map[string]int{"104188": http.StatusNotFound},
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
		{
			// an advisory page of the legacy ID form, for which a 404 is allowed, that responds 403
			name:     "unexpected_advisory_status",
			status:   map[string]int{"HT4436": http.StatusForbidden},
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasPrefix(r.URL.Path, "/en-us/"):
					name := filepath.Join("testdata", "fixtures", tt.name, "en-us", path.Base(r.URL.Path))
					code, ok := tt.status[path.Base(r.URL.Path)]
					if !ok {
						http.ServeFile(w, r, name)
						return
					}
					// the page is served whole, so that the status is all that is at fault
					bs, err := os.ReadFile(name)
					if err != nil {
						t.Errorf("read %s: %v", name, err)
						http.NotFound(w, r)
						return
					}
					w.WriteHeader(code)
					_, _ = w.Write(bs)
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
