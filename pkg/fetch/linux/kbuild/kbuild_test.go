package kbuild_test

import (
	"net/http"
	"net/http/httptest"
	"path"
	"path/filepath"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/linux/kbuild"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

// The fixture tarballs are made as kernel.org makes its own, so that they start
// with the same pax global header: a commit of the tree with fixed dates,
// archived with `git archive --format=tar --prefix=linux-<version>/ HEAD | xz -6 -T1`.
func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		hasError bool
	}{
		{
			name: "happy",
		},
		{
			name: "same-branch",
		},
		{
			name:     "missing-tarball",
			hasError: true,
		},
		{
			name:     "unexpected-prefix",
			hasError: true,
		},
		{
			name:     "no-kbuild",
			hasError: true,
		},
		{
			name:     "truncated-xz",
			hasError: true,
		},
		{
			name:     "nothing-released",
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.ServeFile(w, r, filepath.Join("testdata", "fixtures", tt.name, path.Base(r.URL.Path)))
			}))

			dir := t.TempDir()
			err := kbuild.Fetch(kbuild.WithHTTPClient(ts.Client()), kbuild.WithDir(dir), kbuild.WithRetry(0))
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
