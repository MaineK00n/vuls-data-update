package kbuild_test

import (
	"net/http"
	"net/http/httptest"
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
		name        string
		concurrency int
		hasError    bool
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
			// one tarball at a time gives what the default gives
			name:        "happy",
			concurrency: 1,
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
			// cut off in the index
			name:     "truncated-xz",
			hasError: true,
		},
		{
			// cut off right after its one block, before the index and footer
			name:     "truncated-xz-index",
			hasError: true,
		},
		{
			// the listings hold no tarball, and releases.json no release
			name:     "nothing-released",
			hasError: true,
		},
		{
			// v7.x/ is served, but holds no link the fetcher reads
			name:     "unexpected-listing",
			hasError: true,
		},
		{
			// eol with the listing of pub/linux/kernel/ cut off after v2.6/,
			// leaving v4.x/ out
			name:     "truncated-listing",
			hasError: true,
		},
		{
			// refused before anything is requested
			name:        "unexpected-concurrency",
			concurrency: -1,
			hasError:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.ServeFile(w, r, filepath.Join("testdata", "fixtures", tt.name, filepath.FromSlash(r.URL.Path)))
			}))

			dir := t.TempDir()
			opts := []kbuild.Option{kbuild.WithHTTPClient(ts.Client()), kbuild.WithDir(dir), kbuild.WithRetry(0)}
			if tt.concurrency != 0 {
				opts = append(opts, kbuild.WithConcurrency(tt.concurrency))
			}
			err := kbuild.Fetch(opts...)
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
