package vex_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/vex"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		testdata string
		// cut has the body of the first response fail partway.
		cut      bool
		hasError bool
	}{
		{
			name:     "happy path",
			testdata: "testdata/fixtures/vex-all.tar.xz",
		},
		{
			// A document whose @id is not read would be written to .json,
			// over every other such document, so it fails the fetch instead.
			name:     "unexpected @id",
			testdata: "testdata/fixtures/unexpected-id.tar.xz",
			hasError: true,
		},
		{
			// an @id outside Ubuntu's VEX directory
			name:     "wrong-prefix",
			testdata: "testdata/fixtures/wrong-prefix.tar.xz",
			hasError: true,
		},
		{
			// an @id that names the directory itself
			name:     "prefix-only",
			testdata: "testdata/fixtures/prefix-only.tar.xz",
			hasError: true,
		},
		{
			// an @id that names a directory, which would write cve/.json
			name:     "trailing-slash",
			testdata: "testdata/fixtures/trailing-slash.tar.xz",
			hasError: true,
		},
		{
			// an @id that leads out of the directory
			name:     "parent-dir",
			testdata: "testdata/fixtures/parent-dir.tar.xz",
			hasError: true,
		},
		{
			// an @id that already ends in .json, which would write .json.json
			name:     "json-suffix",
			testdata: "testdata/fixtures/json-suffix.tar.xz",
			hasError: true,
		},
		{
			// two documents with one @id, where the second would overwrite the first
			name:     "duplicate-id",
			testdata: "testdata/fixtures/duplicate-id.tar.xz",
			hasError: true,
		},
		{
			// a document of the older shape whose metadata has no @id
			name:     "older-shape-without-id",
			testdata: "testdata/fixtures/older-shape-without-id.tar.xz",
			hasError: true,
		},
		{
			// cut off right after its one xz block, before the index and
			// footer
			name:     "cut off before the xz index",
			testdata: "testdata/fixtures/vex-all-cut-before-index.tar.xz",
			hasError: true,
		},
		{
			// The archive is cut off partway, as by an HTTP/2 stream error. It
			// is asked for again, and the fetch comes out as if it had not
			// been cut.
			name:     "body cut off partway",
			testdata: "testdata/fixtures/vex-all.tar.xz",
			cut:      true,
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
			dir := t.TempDir()
			err := vex.Fetch(vex.WithHTTPClient(hc), vex.WithDir(dir), vex.WithRetry(retry))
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
