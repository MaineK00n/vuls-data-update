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
			// Version 23 is written afresh: what a past fetch wrote for it goes.
			name:     "happy",
			previous: "testdata/fixtures/happy/previous",
		},
		{
			// Upstream served anolis-8.oval.xml empty for weeks. An empty file says
			// nothing about the version, so it fails the fetch, rather than leave
			// the version unwritten as if it had been withdrawn.
			name:     "empty-file",
			wantErr:  "fetch anolis 8 oval: decode xml: EOF",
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
