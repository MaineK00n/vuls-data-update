package csaf_test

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

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/openeuler/csaf"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name string
		// testdata names the fixture and golden trees, where a case reads and
		// writes what another does.
		testdata string
		// cut has the body of the first document asked for cut off halfway,
		// as by a dropped connection.
		cut      bool
		wantErr  string
		hasError bool
	}{
		{
			// CVE-2026-23490 and CVE-2026-27459 write product ID lists as
			// {"$ref": ...}, and they are written as they are: in the first,
			// product_status.fixed is the list the others refer to, and in the
			// second, it refers to itself.
			name: "happy",
		},
		{
			// repo.openeuler.org now and then cuts a document off partway. It
			// is asked for again, and the fetch comes out as if it had not
			// been cut.
			name:     "cut-body",
			testdata: "happy",
			cut:      true,
		},
		{
			// Once no document holds a reference, ProductIDs has to go.
			name:     "stale",
			wantErr:  "remove ProductIDs, hasRef and this check",
			hasError: true,
		},
		{
			// A run that read no document holds no reference either, but it
			// fails as empty, not as stale.
			name:     "empty",
			wantErr:  "no file written",
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cut atomic.Bool
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p := filepath.Join("testdata", "fixtures", cmp.Or(tt.testdata, tt.name), strings.TrimPrefix(r.URL.Path, "/security/data/csaf/"))
				if tt.cut && strings.HasSuffix(r.URL.Path, ".json") && cut.CompareAndSwap(false, true) {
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
			err := csaf.Fetch(csaf.WithHTTPClient(ts.Client()), csaf.WithDir(dir), csaf.WithRetry(retry), csaf.WithConcurrency(1), csaf.WithWait(0))
			if tt.cut && !cut.Load() {
				t.Error("no document was cut off")
			}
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
				if err := utiltest.Diff(filepath.Join("testdata", "golden", cmp.Or(tt.testdata, tt.name)), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}
