package rss_test

import (
	"cmp"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/jvn/feed/rss"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		lang     string
		wantErr  string
		hasError bool
	}{
		{
			name: "happy",
		},
		{
			// An entry is in two feeds with the same modified: the copy from
			// the newer feed, jvndb.rdf, is kept.
			name: "modified-tie",
		},
		{
			// The copy in the older feed was modified later, so it replaces
			// the newer feed's.
			name: "modified-later",
		},
		{
			// modified is optional in JVNRSS 3.2: when either copy has none,
			// the newer feed's copy is kept.
			name: "modified-missing",
		},
		{
			// A modified that is not W3CDTF fails the fetch rather than losing
			// the comparison as the zero time.
			name:     "modified-invalid",
			wantErr:  `parse modified of JVNDB-2023-000001: unexpected modified format. expected: ["2006-01-02T15:04Z07:00" "2006-01-02T15:04:05Z07:00"], actual: "2023/10/16 17:18"`,
			hasError: true,
		},
		{
			// JVNDB-2023-000078 cites the Japanese alert page at230014 as
			// JPCERT-WR, not JPCERT-AT, so its title is not fetched: the server
			// has no such page, and fetching it would fail.
			name: "en",
			lang: "en",
		},
		{
			name:     "unknown-lang",
			lang:     "fr",
			wantErr:  `unexpected lang. expected: ["ja" "en"], actual: "fr"`,
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host == "www.jpcert.or.jp" {
					// Real JPCERT-AT alert page saved under testdata/fixtures.
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", tt.name, strings.TrimPrefix(r.URL.Path, "/")))
					return
				}
				// Only the feeds of the language asked for, ja by default, are
				// there, so a fetch of the other language's fails.
				if !strings.HasPrefix(r.URL.Path, fmt.Sprintf("/%s/", cmp.Or(tt.lang, "ja"))) {
					http.NotFound(w, r)
					return
				}
				http.ServeFile(w, r, filepath.Join("testdata", "fixtures", tt.name, path.Base(r.URL.Path)))
			}))
			dir := t.TempDir()
			opts := []rss.Option{rss.WithHTTPClient(ts.Client()), rss.WithDir(dir), rss.WithRetry(0)}
			if tt.lang != "" {
				opts = append(opts, rss.WithLang(tt.lang))
			}
			err := rss.Fetch(opts...)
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
				if err := utiltest.Diff(filepath.Join("testdata", "golden", tt.name), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}
