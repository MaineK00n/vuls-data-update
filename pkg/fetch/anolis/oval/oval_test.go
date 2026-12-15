package oval_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/anolis/oval"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name string
		// previous is a tree that a past fetch left in the output directory.
		previous string
		wantErr  string
		hasError bool
	}{
		{
			// Upstream lists anolis-8.oval.xml, of emptyFiles, and serves it
			// empty. Version 23 is written afresh, and the tree a past fetch
			// wrote for version 8 is kept.
			name:     "happy",
			previous: "testdata/fixtures/happy/previous",
		},
		{
			// The tree of a fetch from before the data moved under raw/, with
			// the versions at its top. The sweep keeps raw/ alone, so the tree
			// of version 8 has to be moved under raw/ before it, while that of
			// version 23 is swept: the output is that of happy.
			name:     "happy-top",
			previous: "testdata/fixtures/happy-top/previous",
		},
		{
			// Once upstream serves the file with content, the entry has to go.
			name:     "empty-file-stale",
			wantErr:  "anolis-8.oval.xml is served with content now; remove it from emptyFiles",
			hasError: true,
		},
		{
			// So does it once upstream no longer lists the file, as its tree
			// would otherwise be kept for good.
			name:     "empty-file-dropped",
			wantErr:  "anolis-8.oval.xml is no longer listed; remove it from emptyFiles",
			hasError: true,
		},
		{
			// Only an empty body is skipped: the listed file answering with an
			// error fails the fetch, here a 404, as there is no fixture for it.
			name:     "empty-file-error",
			wantErr:  "fetch anolis 8 oval: error response with status code 404",
			hasError: true,
		},
		{
			// A kept tree is there whatever the fetch got, so a fetch that
			// wrote nothing else has failed.
			name:     "empty-file-only",
			previous: "testdata/fixtures/empty-file-only/previous",
			wantErr:  "no file written",
			hasError: true,
		},
		{
			// A file not listed that is served empty fails, as before.
			name:     "empty-file-unlisted",
			wantErr:  "fetch anolis 7 oval: fetch https://anas.openanolis.cn/api/data/OVAL/anolis-7.oval.xml: empty file",
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/"):
					switch r.URL.Query().Get("format") {
					case "json":
						http.ServeFile(w, r, filepath.Join("testdata", "fixtures", tt.name, "list.json"))
					default:
						http.ServeContent(w, r, "", time.Now(), strings.NewReader(`{"status":{"code":404,"message":"未找到。","redirect_url":null},"data":null}`))
					}
				default:
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", tt.name, path.Base(r.URL.Path)))
				}
			}))
			dir := t.TempDir()
			if tt.previous != "" {
				if err := os.CopyFS(dir, os.DirFS(tt.previous)); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}
			err := oval.Fetch(oval.WithHTTPClient(ts.Client()), oval.WithDir(dir), oval.WithRetry(0))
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
				if err := utiltest.Diff(filepath.Join("testdata", "golden", tt.name), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}
