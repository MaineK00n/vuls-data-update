package amazon_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/amazon"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name        string
		existing    string
		extra       string
		repomd      map[string]string
		updateinfos map[string]string
		hasError    bool
	}{
		{
			// The output tree an earlier run left behind. raw/2022/ has to
			// survive: the AL2022 repository is gone from cdn.amazonlinux.com,
			// this fetcher no longer fetches it, and nothing can rebuild it.
			// Everything else in there has to be swept, raw/2024/ beside it and
			// 2/, which a run wrote before the data moved under raw/ -- keeping
			// raw/2022/ must not turn into keeping everything. Both show up in
			// the one Diff against golden. .git, the rest of the keep set, is
			// pinned by TestRemoveAll in pkg/fetch/util.
			name:     "happy path",
			existing: "testdata/fixtures/existing",
			extra:    "testdata/fixtures/extras-catalog_valid.json",
			repomd: map[string]string{
				"1":                     "testdata/fixtures/repomd_valid.xml",
				"2":                     "testdata/fixtures/repomd_valid.xml",
				"2-emacs":               "testdata/fixtures/repomd_noupdateinfo.xml",
				"2-kernel-5.15":         "testdata/fixtures/repomd_valid.xml",
				"2023":                  "testdata/fixtures/repomd_valid.xml",
				"2023-kernel-livepatch": "testdata/fixtures/repomd_valid.xml",
				"2023-nvidia":           "testdata/fixtures/repomd_valid.xml",
			},
			updateinfos: map[string]string{
				"1":                     "testdata/fixtures/updateinfo_1.xml.gz",
				"2":                     "testdata/fixtures/updateinfo_2.xml.gz",
				"2-kernel-5.15":         "testdata/fixtures/updateinfo_2_kernel-5.15.xml.gz",
				"2023":                  "testdata/fixtures/updateinfo_2023.xml.gz",
				"2023-kernel-livepatch": "testdata/fixtures/updateinfo_2023_kernel-livepatch.xml.gz",
				"2023-nvidia":           "testdata/fixtures/updateinfo_2023_nvidia.xml.gz",
			},
		},
		{
			// The output tree of a run from before the data moved under raw/,
			// with the AL2022 tree at its top. The sweep keeps raw/ alone, so
			// the tree has to be moved under raw/ before it, and comes out
			// where the happy path keeps it: the same golden.
			name:     "happy path, 2022/ at the top",
			existing: "testdata/fixtures/existing-top",
			extra:    "testdata/fixtures/extras-catalog_valid.json",
			repomd: map[string]string{
				"1":                     "testdata/fixtures/repomd_valid.xml",
				"2":                     "testdata/fixtures/repomd_valid.xml",
				"2-emacs":               "testdata/fixtures/repomd_noupdateinfo.xml",
				"2-kernel-5.15":         "testdata/fixtures/repomd_valid.xml",
				"2023":                  "testdata/fixtures/repomd_valid.xml",
				"2023-kernel-livepatch": "testdata/fixtures/repomd_valid.xml",
				"2023-nvidia":           "testdata/fixtures/repomd_valid.xml",
			},
			updateinfos: map[string]string{
				"1":                     "testdata/fixtures/updateinfo_1.xml.gz",
				"2":                     "testdata/fixtures/updateinfo_2.xml.gz",
				"2-kernel-5.15":         "testdata/fixtures/updateinfo_2_kernel-5.15.xml.gz",
				"2023":                  "testdata/fixtures/updateinfo_2023.xml.gz",
				"2023-kernel-livepatch": "testdata/fixtures/updateinfo_2023_kernel-livepatch.xml.gz",
				"2023-nvidia":           "testdata/fixtures/updateinfo_2023_nvidia.xml.gz",
			},
		},
		{
			// 2022/ at the top and under raw/ alike. Which of the two is whole
			// cannot be told, and the sweep would take away the one at the
			// top, so the fetch fails before it, though everything it would
			// fetch is served.
			name:     "2022/ at the top and under raw/",
			existing: "testdata/fixtures/existing-both",
			extra:    "testdata/fixtures/extras-catalog_valid.json",
			repomd: map[string]string{
				"1":                     "testdata/fixtures/repomd_valid.xml",
				"2":                     "testdata/fixtures/repomd_valid.xml",
				"2-emacs":               "testdata/fixtures/repomd_noupdateinfo.xml",
				"2-kernel-5.15":         "testdata/fixtures/repomd_valid.xml",
				"2023":                  "testdata/fixtures/repomd_valid.xml",
				"2023-kernel-livepatch": "testdata/fixtures/repomd_valid.xml",
				"2023-nvidia":           "testdata/fixtures/repomd_valid.xml",
			},
			updateinfos: map[string]string{
				"1":                     "testdata/fixtures/updateinfo_1.xml.gz",
				"2":                     "testdata/fixtures/updateinfo_2.xml.gz",
				"2-kernel-5.15":         "testdata/fixtures/updateinfo_2_kernel-5.15.xml.gz",
				"2023":                  "testdata/fixtures/updateinfo_2023.xml.gz",
				"2023-kernel-livepatch": "testdata/fixtures/updateinfo_2023_kernel-livepatch.xml.gz",
				"2023-nvidia":           "testdata/fixtures/updateinfo_2023_nvidia.xml.gz",
			},
			hasError: true,
		},
		{
			name:  "invalid extras-catalog",
			extra: "testdata/fixtures/extras-catalog_invalid.json",
			repomd: map[string]string{
				"2": "testdata/fixtures/repomd_valid.xml",
			},
			updateinfos: map[string]string{
				"2": "testdata/fixtures/updateinfo_2.xml.gz",
			},
			hasError: true,
		},
		{
			name: "invalid repomd",
			repomd: map[string]string{
				"1": "testdata/fixtures/repomd_invalid.xml",
			},
			updateinfos: map[string]string{
				"1": "testdata/fixtures/updateinfo_1.xml.gz",
			},
			hasError: true,
		},
		{
			name: "invalid updateinfo gzip broken",
			repomd: map[string]string{
				"1": "testdata/fixtures/repomd_valid.xml",
			},
			updateinfos: map[string]string{
				"1": "testdata/fixtures/updateinfo_invalid_gzip.xml.gz",
			},
			hasError: true,
		},
		{
			name: "invalid updateinfo xml broken",
			repomd: map[string]string{
				"1": "testdata/fixtures/repomd_valid.xml",
			},
			updateinfos: map[string]string{
				"1": "testdata/fixtures/updateinfo_invalid_xml.xml.gz",
			},
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "/extras-catalog.json"):
					http.ServeFile(w, r, tt.extra)
				case strings.HasSuffix(r.URL.Path, "/mirror.list"):
					switch {
					case strings.HasPrefix(r.URL.Path, "/2018.03/"):
						if _, err := fmt.Fprintf(w, "http://%s/2018.03/updates/2778354585d0/x86_64", r.Host); err != nil {
							t.Error("unexpected error:", err)
						}
					case strings.HasPrefix(r.URL.Path, "/2/core/"):
						if _, err := fmt.Fprintf(w, "http://%s/2/core/latest/x86_64/5454bdaaf3e2fa8d3aac354bd0b9f21079f8efbfc8b04", r.Host); err != nil {
							t.Error("unexpected error:", err)
						}
					case strings.HasPrefix(r.URL.Path, "/2/extras/emacs"):
						if _, err := fmt.Fprintf(w, "http://%s/2/extras/emacs/25.3/x86_64/1254dd71e49d635ee063d8842db13fcde9283d5756b7d365860a6985c1c94358", r.Host); err != nil {
							t.Error("unexpected error:", err)
						}
					case strings.HasPrefix(r.URL.Path, "/2/extras/kernel-5.15"):
						if _, err := fmt.Fprintf(w, "http://%s/2/extras/kernel-5.15/stable/x86_64/3cea6107e9fffdc60f8ca99c7dac421b427d2ea06003cf5eb970344e4c2e18f4", r.Host); err != nil {
							t.Error("unexpected error:", err)
						}
					case strings.HasPrefix(r.URL.Path, "/al2023/core"):
						if _, err := fmt.Fprintf(w, "http://%s/al2023/core/guids/b9dbfbda87c463b53ce6de759cc6cb527efa01fc5976bb654b201f294c2d099f/x86_64/", r.Host); err != nil {
							t.Error("unexpected error:", err)
						}
					case strings.HasPrefix(r.URL.Path, "/al2023/kernel-livepatch"):
						if _, err := fmt.Fprintf(w, "http://%s/al2023/kernel-livepatch/guids/b9dbfbda87c463b53ce6de759cc6cb527efa01fc5976bb654b201f294c2d099f/x86_64/", r.Host); err != nil {
							t.Error("unexpected error:", err)
						}
					case strings.HasPrefix(r.URL.Path, "/al2023/nvidia"):
						if _, err := fmt.Fprintf(w, "http://%s/al2023/nvidia/guids/b9dbfbda87c463b53ce6de759cc6cb527efa01fc5976bb654b201f294c2d099f/x86_64/", r.Host); err != nil {
							t.Error("unexpected error:", err)
						}
					}

				case strings.HasSuffix(r.URL.Path, "/repomd.xml"):
					switch {
					case strings.HasPrefix(r.URL.Path, "/2018.03/"):
						http.ServeFile(w, r, tt.repomd["1"])
					case strings.HasPrefix(r.URL.Path, "/2/core"):
						http.ServeFile(w, r, tt.repomd["2"])
					case strings.HasPrefix(r.URL.Path, "/2/extras/emacs"):
						http.ServeFile(w, r, tt.repomd["2-emacs"])
					case strings.HasPrefix(r.URL.Path, "/2/extras/kernel-5.15"):
						http.ServeFile(w, r, tt.repomd["2-kernel-5.15"])
					case strings.HasPrefix(r.URL.Path, "/al2023/core"):
						http.ServeFile(w, r, tt.repomd["2023"])
					case strings.HasPrefix(r.URL.Path, "/al2023/kernel-livepatch"):
						http.ServeFile(w, r, tt.repomd["2023-kernel-livepatch"])
					case strings.HasPrefix(r.URL.Path, "/al2023/nvidia"):
						http.ServeFile(w, r, tt.repomd["2023-nvidia"])
					}
				case strings.HasSuffix(r.URL.Path, "/updateinfo.xml.gz"):
					switch {
					case strings.HasPrefix(r.URL.Path, "/2018.03/"):
						http.ServeFile(w, r, tt.updateinfos["1"])
					case strings.HasPrefix(r.URL.Path, "/2/core"):
						http.ServeFile(w, r, tt.updateinfos["2"])
					case strings.HasPrefix(r.URL.Path, "/2/extras/kernel-5.15"):
						http.ServeFile(w, r, tt.updateinfos["2-kernel-5.15"])
					case strings.HasPrefix(r.URL.Path, "/al2023/core"):
						http.ServeFile(w, r, tt.updateinfos["2023"])
					case strings.HasPrefix(r.URL.Path, "/al2023/kernel-livepatch"):
						http.ServeFile(w, r, tt.updateinfos["2023-kernel-livepatch"])
					case strings.HasPrefix(r.URL.Path, "/al2023/nvidia"):
						http.ServeFile(w, r, tt.updateinfos["2023-nvidia"])
					}
				}
			}))
			dir := t.TempDir()
			if tt.existing != "" {
				if err := os.CopyFS(dir, os.DirFS(tt.existing)); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}

			err := amazon.Fetch(amazon.WithHTTPClient(ts.Client()), amazon.WithDir(dir), amazon.WithRetry(0))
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
