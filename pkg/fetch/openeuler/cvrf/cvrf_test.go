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
		cut      bool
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
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cut atomic.Bool
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
