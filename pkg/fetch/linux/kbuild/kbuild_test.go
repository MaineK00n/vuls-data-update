package kbuild_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/linux/kbuild"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

// The fixture tarballs are made as kernel.org makes its own, so that they start
// with the same pax global header: a commit of the tree with fixed dates,
// archived with `git archive --format=tar --prefix=linux-<version>/ HEAD | xz -6 -T1`.
// Each case serves its fixture directory at the paths of the URLs requested.
func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		versions []string
		existing bool // copy testdata/fixtures/<name>/existing into the output first
		hasError bool
	}{
		{
			name: "happy",
		},
		{
			name: "same-branch",
		},
		{
			name:     "versions",
			versions: []string{"2.6.32.71", "4.19.325"},
		},
		{
			name:     "keep",
			existing: true,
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
		{
			name:     "unexpected-version",
			versions: []string{"2.4.37"},
			hasError: true,
		},
		{
			name:     "two-versions-of-a-branch",
			versions: []string{"4.19.324", "4.19.325"},
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.ServeFile(w, r, filepath.Join("testdata", "fixtures", tt.name, filepath.FromSlash(r.URL.Path)))
			}))

			dir := t.TempDir()
			if tt.existing {
				if err := os.CopyFS(dir, os.DirFS(filepath.Join("testdata", "fixtures", tt.name, "existing"))); err != nil {
					t.Fatalf("copy existing. err: %v", err)
				}
			}

			err := kbuild.Fetch(tt.versions, kbuild.WithHTTPClient(ts.Client()), kbuild.WithDir(dir), kbuild.WithRetry(0))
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
