package osv_test

import (
	"cmp"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/openeuler/osv"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name string
		// fixture names the fixture tree, where a case reads what another
		// does.
		fixture string
		// cut has the body of the first document asked for, after all.json,
		// cut off halfway, as by a dropped connection.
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
				p := filepath.Join("testdata", "fixtures", cmp.Or(tt.fixture, tt.name), path.Base(r.URL.Path))
				if tt.cut && path.Base(r.URL.Path) != "all.json" && cut.CompareAndSwap(false, true) {
					bs, err := os.ReadFile(p)
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					// Half of the document, and then the connection is gone.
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
			err := osv.Fetch(osv.WithHTTPClient(ts.Client()), osv.WithDir(dir), osv.WithRetry(retry), osv.WithConcurrency(1), osv.WithWait(0))
			if tt.cut && !cut.Load() {
				t.Error("no document was cut off")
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
