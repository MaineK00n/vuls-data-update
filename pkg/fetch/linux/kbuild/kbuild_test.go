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
// Each case serves its fixture directory at the paths of the URLs requested,
// the directories as listings.
func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		existing bool // copy testdata/fixtures/<name>/existing into the output first
		hasError bool
	}{
		{
			// the branches releases.json lists, found in the listings too
			name: "happy",
		},
		{
			name: "same-branch",
		},
		{
			// branches releases.json no longer lists, found in the listings
			// only, 2.6.32 in v2.6/longterm/v2.6.32/
			name: "eol",
		},
		{
			// 7.3 is at an older release and is fetched again; 4.19 is no
			// longer found and is left as it is
			name:     "keep",
			existing: true,
		},
		{
			// 7.3 is at its latest release, so its tarball (not one here) is
			// not fetched; only its release.json is written again
			name:     "reuse",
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
