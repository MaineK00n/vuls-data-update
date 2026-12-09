package salsa_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/debian/tracker/salsa"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		testdata string
		// overlay holds files served in place of those of the release mirrors
		overlay  string
		hasError bool
	}{
		{
			name:     "happy path",
			testdata: "testdata/fixtures/security-tracker-master.tar.gz",
		},
		{
			// bookworm-security main's Sources.xz in two xz blocks, one per
			// paragraph, cut off after the first: one complete paragraph, and
			// no index or footer
			name:     "Sources.xz cut off at a block boundary",
			testdata: "testdata/fixtures/security-tracker-master.tar.gz",
			overlay:  "testdata/fixtures/cut-sources",
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Every source is fetched over https, which the in-memory network
				// serves over TLS, so a request without TLS comes from a plain http URL.
				if r.TLS == nil {
					t.Errorf("unexpected plain http request: http://%s%s", r.Host, r.URL.RequestURI())
					http.Error(w, "Client sent an HTTP request to an HTTPS server.", http.StatusBadRequest)
					return
				}

				// The in-memory network routes every mirror host here, so the
				// fixtures are keyed by the production host and path.
				rel := filepath.FromSlash(strings.TrimPrefix(r.URL.Path, "/"))
				switch r.Host {
				case "salsa.debian.org":
					http.ServeFile(w, r, tt.testdata)
				case "archive.debian.org":
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", "archive", rel))
				default:
					if tt.overlay != "" {
						if _, err := os.Stat(filepath.Join(tt.overlay, rel)); err == nil {
							http.ServeFile(w, r, filepath.Join(tt.overlay, rel))
							return
						}
					}
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", "release", rel))
				}
			}))

			dir := t.TempDir()
			err := salsa.Fetch(salsa.WithHTTPClient(ts.Client()), salsa.WithDir(dir), salsa.WithRetry(0))
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred, test passed
				return
			default:
				if err := utiltest.Diff(filepath.Join("testdata", "golden"), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}
