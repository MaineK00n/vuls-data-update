package cpe_test

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/api/cpe"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name          string
		args          []cpe.Option
		fixturePrefix string
		// phantoms stands in for phantomSlots, which none of the fixtures
		// reaches otherwise.
		phantoms [][2]int
		wantErr  string
		hasError bool
	}{
		{
			// A fetch that finds nothing has failed.
			name:          "empty",
			fixturePrefix: "empty",
			hasError:      true,
		},
		{
			name:          "1 item",
			fixturePrefix: "1_item",
		},
		{
			name:          "Precisely single page",
			fixturePrefix: "3_items",
		},
		{
			name:          "Multiple pages",
			fixturePrefix: "3_pages",
		},
		{
			// The totalResults is 7 initially, but increases to 8 after 2nd page.
			name:          "Total count increase in the middle of command execution",
			fixturePrefix: "increase",
		},
		{
			name:          "With API Key",
			args:          []cpe.Option{cpe.WithAPIKey("foobar")},
			fixturePrefix: "3_pages",
		},
		{
			name: "specify start and end mod date",
			args: []cpe.Option{
				cpe.WithLastModStartDate(new(time.Date(2023, time.November, 14, 21, 35, 0, 0, time.UTC))),
				cpe.WithLastModEndDate(new(time.Date(2023, time.November, 14, 21, 40, 0, 0, time.UTC))),
			},
			fixturePrefix: "moddate",
		},
		{
			// NVD counts slots it serves on no page: the middle page holds
			// one, so it serves two of three.
			name:          "Phantom slot in a middle page",
			fixturePrefix: "phantom",
			phantoms:      [][2]int{{4, 5}},
		},
		{
			name:          "Phantom slot in the last page",
			fixturePrefix: "phantom-last",
			phantoms:      [][2]int{{7, 8}},
		},
		{
			// CPEs were added after the first call, so the last page serves
			// more than the first total left for it, less its phantom slot.
			name:          "Phantom slot in a last page that grew",
			fixturePrefix: "phantom-increase",
			phantoms:      [][2]int{{6, 7}},
		},
		{
			// Without the slot listed, the short page fails as before.
			name:          "Phantom slot not listed",
			fixturePrefix: "phantom",
			wantErr:       "unexpected results at startIndex: 3, expected: 3 actual: 2",
			hasError:      true,
		},
		{
			// The page that holds the listed slot is served full: the slot
			// is gone upstream, and the entry has to go too.
			name:          "Phantom slot served now",
			fixturePrefix: "3_pages",
			phantoms:      [][2]int{{4, 5}},
			wantErr:       "remove them from phantomSlots",
			hasError:      true,
		},
		{
			// The page comes shorter than its phantom slots account for.
			name:          "Page shorter than its phantom slots",
			fixturePrefix: "phantom-short",
			phantoms:      [][2]int{{4, 5}},
			wantErr:       "expected: 2 (3, less phantom slots: 1) actual: 1",
			hasError:      true,
		},
		{
			// A lastMod window numbers its CPEs differently, so the slots
			// are not applied to it.
			name: "Phantom slots outside the full listing",
			args: []cpe.Option{
				cpe.WithLastModStartDate(new(time.Date(2023, time.November, 14, 21, 35, 0, 0, time.UTC))),
				cpe.WithLastModEndDate(new(time.Date(2023, time.November, 14, 21, 40, 0, 0, time.UTC))),
			},
			fixturePrefix: "moddate",
			phantoms:      [][2]int{{0, 1}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer cpe.SetPhantomSlots(tt.phantoms)()

			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				startIndex := "0"
				if value := r.URL.Query().Get("startIndex"); value != "" {
					startIndex = value
				}
				resultsPerPage := "2000"
				if value := r.URL.Query().Get("resultsPerPage"); value != "" {
					resultsPerPage = value
				}

				switch {
				case r.URL.Query().Has("lastModStartDate") && r.URL.Query().Has("lastModEndDate"):
					f, err := os.Open(filepath.Join("testdata", "fixtures", tt.fixturePrefix, fmt.Sprintf("%s-%s.json", startIndex, resultsPerPage)))
					if err != nil {
						http.Error(w, fmt.Sprintf("Internal Server Error. err: %s", err), http.StatusInternalServerError)
					}
					defer f.Close()

					var base struct {
						StartIndex     int    `json:"startIndex"`
						ResultsPerPage int    `json:"resultsPerPage"`
						TotalResults   int    `json:"totalResults"`
						Format         string `json:"format"`
						Version        string `json:"version"`
						Timestamp      string `json:"timestamp"`
						Products       []struct {
							CPE cpe.CPE `json:"cpe"`
						} `json:"products"`
					}
					if err := json.UnmarshalRead(f, &base); err != nil {
						http.Error(w, fmt.Sprintf("Internal Server Error. err: %s", err), http.StatusInternalServerError)
					}

					s, err := time.Parse("2006-01-02T15:04:05.000-07:00", strings.ReplaceAll(r.URL.Query().Get("lastModStartDate"), "%2B", "+"))
					if err != nil {
						http.Error(w, fmt.Sprintf("Internal Server Error. err: %s", err), http.StatusInternalServerError)
					}
					e, err := time.Parse("2006-01-02T15:04:05.000-07:00", strings.ReplaceAll(r.URL.Query().Get("lastModEndDate"), "%2B", "+"))
					if err != nil {
						http.Error(w, fmt.Sprintf("Internal Server Error. err: %s", err), http.StatusInternalServerError)
					}

					var filtered []struct {
						CPE cpe.CPE `json:"cpe"`
					}
					for _, p := range base.Products {
						t, err := time.Parse("2006-01-02T15:04:05.000", p.CPE.LastModified)
						if err != nil {
							http.Error(w, fmt.Sprintf("Internal Server Error. err: %s", err), http.StatusInternalServerError)
						}

						if (t.Equal(s) || t.After(s)) && (t.Equal(e) || t.Before(e)) {
							filtered = append(filtered, p)
						}
					}

					base.TotalResults = len(filtered)
					end := min(base.StartIndex+base.ResultsPerPage, base.TotalResults)
					base.Products = filtered[base.StartIndex:end]

					bs, err := json.Marshal(base)
					if err != nil {
						http.Error(w, fmt.Sprintf("Internal Server Error. err: %s", err), http.StatusInternalServerError)
					}

					i, err := f.Stat()
					if err != nil {
						http.Error(w, fmt.Sprintf("Internal Server Error. err: %s", err), http.StatusInternalServerError)
					}

					http.ServeContent(w, r, filepath.Join("testdata", "fixtures", tt.fixturePrefix, fmt.Sprintf("%s-%s.json", startIndex, resultsPerPage)), i.ModTime(), bytes.NewReader(bs))
				default:
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", tt.fixturePrefix, fmt.Sprintf("%s-%s.json", startIndex, resultsPerPage)))
				}
			}))
			dir := t.TempDir()
			err := cpe.Fetch(append(tt.args, cpe.WithHTTPClient(ts.Client()), cpe.WithDir(dir), cpe.WithRetry(0), cpe.WithConcurrency(3), cpe.WithWait(0), cpe.WithResultsPerPage(3))...)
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
				if err := utiltest.Diff(filepath.Join("testdata", "golden", tt.fixturePrefix), dir); err != nil {
					t.Error("unexpected error:", err)
				}

			}
		})
	}
}

func TestPhantomsIn(t *testing.T) {
	tests := []struct {
		name  string
		slots [][2]int
		start int
		n     int
		want  int
	}{
		{name: "slot inside the page", slots: [][2]int{{4, 9}}, start: 0, n: 10, want: 5},
		{name: "slot before the page", slots: [][2]int{{4, 9}}, start: 10, n: 10, want: 0},
		{name: "slot across the start of the page", slots: [][2]int{{8, 12}}, start: 10, n: 10, want: 2},
		{name: "slot across the end of the page", slots: [][2]int{{8, 12}}, start: 0, n: 10, want: 2},
		{name: "slot wider than the page", slots: [][2]int{{0, 30}}, start: 10, n: 10, want: 10},
		{name: "several slots", slots: [][2]int{{1, 2}, {3, 5}, {12, 13}}, start: 0, n: 10, want: 3},
		{name: "empty page", slots: [][2]int{{4, 9}}, start: 5, n: 0, want: 0},
		{name: "no slots", start: 0, n: 10, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			defer cpe.SetPhantomSlots(tt.slots)()
			if got := cpe.PhantomsIn(tt.start, tt.n); got != tt.want {
				t.Errorf("PhantomsIn(%d, %d) = %d, want %d", tt.start, tt.n, got, tt.want)
			}
		})
	}
}
