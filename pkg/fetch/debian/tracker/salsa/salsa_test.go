package salsa_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/debian/tracker/salsa"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		testdata string
		// overlay holds files served in place of those of the release mirrors
		overlay string
		// cut names the file whose first response is cut off halfway, as by
		// a dropped connection, and with cutEvery every response of it.
		cut      string
		cutEvery bool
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
		{
			// The tracker's tarball is cut off partway, as by a dropped
			// connection. It is asked for again, and the fetch comes out as if
			// it had not been cut.
			name:     "tarball cut off partway",
			testdata: "testdata/fixtures/security-tracker-master.tar.gz",
			cut:      "security-tracker-master.tar.gz",
		},
		{
			// So is an index of the sources, fetched by a client of its own.
			name:     "sources cut off partway",
			testdata: "testdata/fixtures/security-tracker-master.tar.gz",
			cut:      "Sources.xz",
		},
		{
			// Cut off on every attempt, the index fails the fetch with what
			// went wrong, rather than as if there were no index at all.
			name:     "sources cut off on every attempt",
			testdata: "testdata/fixtures/security-tracker-master.tar.gz",
			cut:      "Sources.xz",
			cutEvery: true,
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cut atomic.Bool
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
				var p string
				switch r.Host {
				case "salsa.debian.org":
					p = tt.testdata
				case "archive.debian.org":
					p = filepath.Join("testdata", "fixtures", "archive", rel)
				default:
					p = filepath.Join("testdata", "fixtures", "release", rel)
					if tt.overlay != "" {
						if _, err := os.Stat(filepath.Join(tt.overlay, rel)); err == nil {
							p = filepath.Join(tt.overlay, rel)
						}
					}
				}
				// A file the fixtures do not have is left to ServeFile, whose
				// 404 has the fetcher try the next compression.
				if tt.cut != "" && path.Base(r.URL.Path) == tt.cut {
					if bs, err := os.ReadFile(p); err == nil && (!cut.Swap(true) || tt.cutEvery) {
						// Half of the file, and then the connection is gone.
						w.Header().Set("Content-Length", strconv.Itoa(len(bs)))
						_, _ = w.Write(bs[:len(bs)/2])
						_ = http.NewResponseController(w).Flush()
						panic(http.ErrAbortHandler)
					}
				}
				http.ServeFile(w, r, p)
			}))

			retry := 0
			if tt.cut != "" {
				retry = 1
			}
			dir := t.TempDir()
			err := salsa.Fetch(salsa.WithHTTPClient(ts.Client()), salsa.WithDir(dir), salsa.WithRetry(retry))
			if tt.cut != "" && !cut.Load() {
				t.Errorf("no %s was cut off", tt.cut)
			}
			if tt.cutEvery && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("error = %v, want the cut's %v", err, io.ErrUnexpectedEOF)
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
				if err := utiltest.Diff(filepath.Join("testdata", "golden"), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}
