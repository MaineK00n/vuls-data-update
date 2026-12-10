package osv_test

import (
	"cmp"
	"errors"
	"net/http"
	"net/http/httptest"
	"path"
	"path/filepath"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/osv"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name string
		// fixture names the fixture tree, where a case reads what another
		// does.
		fixture string
		// cut has the body of the first response fail partway.
		cut      bool
		hasError bool
	}{
		{
			name: "happy",
		},
		{
			// happy cut off right after its one xz block, before the index
			// and footer
			name:     "cut-before-index",
			hasError: true,
		},
		{
			// The archive is cut off partway, as by an HTTP/2 stream error. It
			// is asked for again, and the fetch comes out as if it had not
			// been cut.
			name:    "cut-body",
			fixture: "happy",
			cut:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.ServeFile(w, r, filepath.Join("testdata", "fixtures", cmp.Or(tt.fixture, tt.name), path.Base(r.URL.Path)))
			}))
			hc, retry := ts.Client(), 0
			var cut *utiltest.CutBody
			if tt.cut {
				cut = &utiltest.CutBody{Next: hc.Transport, After: 16, Err: errors.New("stream error: stream ID 1; INTERNAL_ERROR; received from peer")}
				hc, retry = &http.Client{Transport: cut}, 1
			}
			dir := t.TempDir()
			err := osv.Fetch(osv.WithHTTPClient(hc), osv.WithDir(dir), osv.WithRetry(retry))
			if cut != nil && !cut.Cut() {
				t.Error("no response was cut off")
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
