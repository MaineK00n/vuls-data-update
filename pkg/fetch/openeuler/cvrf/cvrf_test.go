package cvrf_test

import (
	"cmp"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/openeuler/cvrf"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name string
		// fixture names the fixture tree, where a case reads what another
		// does.
		fixture string
		// cut has the body of the first advisory asked for cut off halfway,
		// as by a dropped connection.
		cut bool
		// redirect has a request for each path it holds answered with a
		// redirect to the path it maps to.
		redirect map[string]string
		// An error case serves an advisory of each kind beside the fault it
		// is named for, unless that fault is a kind left empty, so that
		// EnsureWritten finding a section empty cannot pass for it.
		hasError bool
	}{
		{
			name: "happy",
		},
		{
			// repo.openeuler.org now and then cuts a response off partway. It
			// is asked for again, and the fetch comes out as if it had not
			// been cut.
			name:    "cut-body",
			fixture: "happy",
			cut:     true,
		},
		{
			// cvrf/index.txt names nothing, so SA is not written. The fetch
			// fails, though hotpatch_cvrf fills HotPatchSA.
			name:     "empty-cvrf-index",
			hasError: true,
		},
		{
			// hotpatch_cvrf/index.txt names both files of missingFiles, which
			// are answered 404 and skipped, and the rest is written as in
			// happy.
			name: "missing-files",
		},
		{
			// 1012 is answered with a redirect to 1020, which is not there
			// either. It is skipped by the URL index.txt names, and the rest
			// is written as in happy.
			name:    "missing-files-redirected",
			fixture: "missing-files",
			redirect: map[string]string{
				"/security/data/hotpatch_cvrf/2025/cvrf-openEuler-HotPatchSA-2025-1012.xml": "/security/data/hotpatch_cvrf/2025/cvrf-openEuler-HotPatchSA-2025-1020.xml",
			},
		},
		{
			// hotpatch_cvrf/index.txt names nothing but the files of
			// missingFiles, so HotPatchSA is not written once both are
			// skipped. The fetch fails, though cvrf fills SA.
			name:     "missing-files-only",
			hasError: true,
		},
		{
			// A file of missingFiles is served now, as a document that would
			// be written fine, so the entry has to go.
			name:     "missing-files-stale",
			hasError: true,
		},
		{
			// A 404 for a file that is not in missingFiles fails the fetch as
			// before, though missingFiles names its neighbours.
			name:     "missing-files-unlisted",
			hasError: true,
		},
		{
			// 1014, which missingFiles does not name, is answered with a
			// redirect to 1012, which it does. The 404 that ends 1014 fails
			// the fetch all the same.
			name:    "missing-files-unlisted-redirected",
			fixture: "missing-files-unlisted",
			redirect: map[string]string{
				"/security/data/hotpatch_cvrf/2025/cvrf-openEuler-HotPatchSA-2025-1014.xml": "/security/data/hotpatch_cvrf/2025/cvrf-openEuler-HotPatchSA-2025-1012.xml",
			},
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cut atomic.Bool
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if to, ok := tt.redirect[r.URL.Path]; ok {
					http.Redirect(w, r, to, http.StatusFound)
					return
				}
				p := filepath.Join("testdata", "fixtures", cmp.Or(tt.fixture, tt.name), strings.TrimPrefix(r.URL.Path, "/security/data/"))
				if tt.cut && strings.HasSuffix(r.URL.Path, ".xml") && cut.CompareAndSwap(false, true) {
					bs, err := os.ReadFile(p)
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					// Half of the advisory, and then the connection is gone.
					w.Header().Set("Content-Length", strconv.Itoa(len(bs)))
					_, _ = w.Write(bs[:len(bs)/2])
					_ = http.NewResponseController(w).Flush()
					panic(http.ErrAbortHandler)
				}
				http.ServeFile(w, r, p)
			}))
			retry := 0
			if tt.cut {
				retry = 1
			}
			dir := t.TempDir()
			err := cvrf.Fetch(cvrf.WithHTTPClient(ts.Client()), cvrf.WithDir(dir), cvrf.WithRetry(retry), cvrf.WithConcurrency(1), cvrf.WithWait(0))
			if tt.cut && !cut.Load() {
				t.Error("no advisory was cut off")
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
