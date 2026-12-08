package v2_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	v2 "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/feed/cpematch/v2"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		testdata string
		// cut has the body of the first response fail partway.
		cut      bool
		wantErr  string
		hasError bool
	}{
		{
			name:     "happy path",
			testdata: "testdata/fixtures/nvdcpematch-2.0.tar.gz",
		},
		{
			// NVD now and then cuts a feed off partway with an HTTP/2 stream
			// error. The feed is cut off here, is asked for again, and the
			// fetch comes out as if it had not been.
			name:     "body cut off partway",
			testdata: "testdata/fixtures/nvdcpematch-2.0.tar.gz",
			cut:      true,
		},
		{
			// A feed with nothing in it writes nothing, and that has failed,
			// although the spooled body lies in the output directory while
			// it is read.
			name:     "empty feed",
			testdata: "testdata/fixtures/empty.tar.gz",
			wantErr:  "no file written under",
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.ServeFile(w, r, tt.testdata)
			}))

			hc, retry := ts.Client(), 0
			var cut *utiltest.CutBody
			if tt.cut {
				cut = &utiltest.CutBody{Next: hc.Transport, After: 16, Err: errors.New("stream error: stream ID 1; INTERNAL_ERROR; received from peer")}
				hc, retry = &http.Client{Transport: cut}, 1
			}
			// The body is spooled in the output directory, as if the
			// temporary directory were set to it, so the check of what the
			// fetch wrote must not count the spooled file. os.TempDir reads
			// TMPDIR on Unix and TMP on Windows.
			dir := t.TempDir()
			t.Setenv("TMPDIR", dir)
			t.Setenv("TMP", dir)
			err := v2.Fetch(v2.WithHTTPClient(hc), v2.WithDir(dir), v2.WithRetry(retry))
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("Fetch() error = %v, want it to contain %q", err, tt.wantErr)
			}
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
