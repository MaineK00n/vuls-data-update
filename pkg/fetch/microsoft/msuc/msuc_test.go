package msuc_test

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/msuc"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name string
		// fixture names the fixture tree, where a case reads another's.
		fixture string
		// golden names the golden tree, where a case writes something other
		// than what the happy case writes.
		golden string
		// opts are passed after the test's own, so they override them.
		opts    []msuc.Option
		queries []string
		// unanswered is, by query, how many times its search is answered with
		// the page shell and nothing in it, as a throttled catalog answers,
		// before it is answered from its fixture.
		unanswered map[string]int
		// wantSearches is, by query, how many times its search should have
		// been asked, where the case says.
		wantSearches map[string]int
		wantLogs     []string
		wantErr      string
		hasError     bool
	}{
		{
			name:    "happy",
			queries: []string{"KB5025239"},
			// The catalog would not serve one of the pages the crawl reached,
			// so the walk stopped there. Name it: the log is the only trace a
			// truncated crawl leaves -- and keep it out of the count, which is
			// of records written. Five updates are walked here, four written.
			wantLogs: []string{
				"updateids=00000000-1519-4df8-85c1-d985be7f49c3",
				`msg="Fetched updates" count=4`,
			},
		},
		{
			// The catalog answering "we found nothing" is a normal miss: that
			// seed's update has been expired out of the catalog. The queries
			// that do land still have to come through untouched.
			name:    "partial-no-result",
			queries: []string{"KB5025239", "KB5040427"},
			// Naming the seed that missed is what a seed-list review reads.
			wantLogs: []string{"queries=KB5040427"},
		},
		{
			// Nothing found for any seed, though, is a seed list that has
			// stopped describing anything the catalog holds.
			name:     "no-result",
			queries:  []string{"KB5025239"},
			wantErr:  "all 1 search queries found nothing",
			hasError: true,
		},
		{
			// Not the search page at all: the catalog answers its home page and
			// Thanks.aspx with HTTP 200 as well, and neither can be read the way
			// the search page is.
			name:     "no-container",
			queries:  []string{"KB5025239"},
			wantErr:  "no result container",
			hasError: true,
		},
		{
			// The crawl reached something that is not an update page. Every
			// field is read out of an element, so it would otherwise parse into
			// an update of empty strings and be written out as a good record.
			name:     "bad-update-page",
			queries:  []string{"KB5025239"},
			wantErr:  "no title element",
			hasError: true,
		},
		{
			// A probe can be answered with a no-result, and that seed is named
			// as a miss like one a pass finds nothing for.
			name:         "throttled-no-result",
			queries:      []string{"KB5025239", "KB5040427"},
			unanswered:   map[string]int{"KB5040427": 1},
			wantSearches: map[string]int{"KB5025239": 1, "KB5040427": 2},
			wantLogs: []string{
				`msg="Search probe" query=KB5040427 answered=true`,
				"queries=KB5040427",
				"no_result=1 unanswered=0 update_ids=2 retries=1",
			},
		},
		{
			// Neither result rows nor a no-result message: the catalog never
			// really answered, which is what a throttled search looks like.
			// Still unanswered once the retries run out, it has to fail rather
			// than yield an empty result that would be published over the last
			// good one.
			name:     "unanswered",
			queries:  []string{"KB5025239"},
			wantErr:  "neither results nor a no-result message, after 2 retries",
			hasError: true,
		},
		{
			// The catalog stops answering a client that has spent its quota of
			// searches, and answers again once it has gone quiet. After each
			// pause, twice the last, one unanswered search is asked on its own,
			// and the fetch comes out as whole as if it had been answered the
			// first time.
			name:         "throttled",
			queries:      []string{"KB5025239"},
			unanswered:   map[string]int{"KB5025239": 2},
			wantSearches: map[string]int{"KB5025239": 3},
			wantLogs: []string{
				`msg="Search pass" pass=0 asked=1 unanswered=1`,
				`msg="search queries were not answered; pausing before asking one of them again" unanswered=1 wait=1ms`,
				`msg="Search probe" query=KB5025239 answered=false`,
				`msg="search queries were not answered; pausing before asking one of them again" unanswered=1 wait=2ms`,
				`msg="Search probe" query=KB5025239 answered=true`,
				"unanswered=0 update_ids=2 retries=2",
			},
		},
		{
			// What each pass gets is kept: here a result, a no-result and two
			// searches answered only later. Once the probe is answered, the
			// rest are asked again together, and the crawl starts from the
			// update IDs of every pass.
			name:       "throttled-mixed",
			queries:    []string{"KB5025239", "KB5040427", "KB0000001", "KB0000002"},
			unanswered: map[string]int{"KB0000001": 1, "KB0000002": 1},
			// One of the two is asked again alone, and the other only after.
			wantSearches: map[string]int{"KB5025239": 1, "KB5040427": 1, "KB0000001": 2, "KB0000002": 2},
			wantLogs: []string{
				`msg="Search pass" pass=0 asked=4 unanswered=2`,
				`msg="Search pass" pass=1 asked=1 unanswered=0`,
				"queries=KB5040427",
				"no_result=1 unanswered=0 update_ids=4 retries=1",
			},
		},
		{
			// No pause is longer than searchWaitMax, the first one included,
			// even where searchWaitMin is set above it.
			name:         "throttled-wait-max",
			fixture:      "throttled",
			opts:         []msuc.Option{msuc.WithSearchWaitMin(4 * time.Millisecond), msuc.WithSearchWaitMax(2 * time.Millisecond)},
			queries:      []string{"KB5025239"},
			unanswered:   map[string]int{"KB5025239": 1},
			wantSearches: map[string]int{"KB5025239": 2},
			wantLogs: []string{
				`msg="search queries were not answered; pausing before asking one of them again" unanswered=1 wait=2ms`,
				`msg="Search probe" query=KB5025239 answered=true`,
			},
		},
		{
			// One unanswered search is enough, even where others landed: a
			// throttled run that still finds something would otherwise publish
			// a result short by however much it was not told about.
			name:    "partial-unanswered",
			queries: []string{"KB5025239", "KB0000000"},
			// Which queries went unanswered is what a retry is decided on, and
			// only those are asked again.
			wantSearches: map[string]int{"KB5025239": 1, "KB0000000": 3},
			wantLogs: []string{
				`msg="Search pass" pass=0 asked=2 unanswered=1`,
				`msg="Search probe" query=KB0000000 answered=false`,
				"queries=KB0000000",
			},
			wantErr:  "neither results nor a no-result message",
			hasError: true,
		},
		{
			// A .NET Framework rollup is written out with the files its
			// download dialog lists, which are named after the per-version
			// packages it installs.
			name:     "download",
			golden:   "download",
			queries:  []string{"KB5139776"},
			wantLogs: []string{`msg="Fetch download files" count=1`},
		},
		{
			// The catalog sends a dialog request it cannot answer to an error
			// page, served with HTTP 200. Writing the rollup without its files
			// would leave out the packages it installs, so the fetch fails.
			name:     "download-error-page",
			queries:  []string{"KB5139776"},
			wantErr:  `unexpected url path. expected: "DownloadDialog.aspx", actual: "ErrorInline.aspx"`,
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixture := tt.name
			if tt.fixture != "" {
				fixture = tt.fixture
			}
			golden := "happy"
			if tt.golden != "" {
				golden = tt.golden
			}

			var mu sync.Mutex
			searched := make(map[string]int)
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch path.Base(r.URL.Path) {
				case "Search.aspx":
					bs, err := io.ReadAll(r.Body)
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					q := strings.TrimPrefix(string(bs), "q=")
					mu.Lock()
					n := searched[q]
					searched[q]++
					mu.Unlock()
					if n < tt.unanswered[q] {
						http.ServeFile(w, r, filepath.Join("testdata", "fixtures", fixture, "Search.aspx", fmt.Sprintf("%s.unanswered", q)))
						return
					}
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", fixture, "Search.aspx", q))
				case "ScopedViewInline.aspx":
					switch r.URL.Query().Get("updateid") {
					case "00000000-1519-4df8-85c1-d985be7f49c3":
						http.Redirect(w, r, "/Thanks.aspx?id=190", http.StatusFound)
					default:
						http.ServeFile(w, r, filepath.Join("testdata", "fixtures", fixture, "ScopedViewInline.aspx", r.URL.Query().Get("updateid")))
					}
				case "Thanks.aspx":
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", fixture, "Thanks.aspx", r.URL.Query().Get("id")))
				case "DownloadDialog.aspx":
					var us []struct {
						UpdateID string `json:"updateID"`
					}
					if err := json.Unmarshal([]byte(r.PostFormValue("updateIDs")), &us); err != nil || len(us) != 1 {
						http.Error(w, fmt.Sprintf("unexpected updateIDs: %q", r.PostFormValue("updateIDs")), http.StatusBadRequest)
						return
					}
					// The catalog answers a dialog request for an update it
					// does not know with a redirect to its error page.
					p := filepath.Join("testdata", "fixtures", fixture, "DownloadDialog.aspx", us[0].UpdateID)
					if _, err := os.Stat(p); err != nil {
						http.Redirect(w, r, "/ErrorInline.aspx?id=2380070948", http.StatusFound)
						return
					}
					http.ServeFile(w, r, p)
				case "ErrorInline.aspx":
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", fixture, "ErrorInline.aspx", r.URL.Query().Get("id")))
				default:
					http.NotFound(w, r)
				}
			}))

			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			dir := t.TempDir()
			err := msuc.Fetch(tt.queries, append([]msuc.Option{msuc.WithHTTPClient(ts.Client()), msuc.WithDir(dir), msuc.WithRetry(0), msuc.WithWait(0), msuc.WithSearchRetry(2), msuc.WithSearchWaitMin(time.Millisecond), msuc.WithSearchWaitMax(time.Second)}, tt.opts...)...)

			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("Fetch() error = %v, want it to contain %q", err, tt.wantErr)
			}

			if tt.wantSearches != nil {
				mu.Lock()
				diff := cmp.Diff(tt.wantSearches, searched)
				mu.Unlock()
				if diff != "" {
					t.Errorf("searches by query (-expected +got):\n%s", diff)
				}
			}

			for _, want := range tt.wantLogs {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("Fetch() log does not contain %q, log:\n%s", want, logs.String())
				}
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
				if err := utiltest.Diff(filepath.Join("testdata", "golden", golden), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

func TestParseDownloadDialog(t *testing.T) {
	tests := []struct {
		name      string
		body      string
		wantID    string
		wantFiles []msuc.DownloadFile
		wantErr   string
	}{
		{
			// The files come out sorted, whatever order the dialog lists them
			// in. Fields the parser does not keep are skipped.
			name: "happy",
			body: `var downloadInformation;
downloadInformation = new Array();
downloadInformation[0] = new Object();
downloadInformation[0].updateID ='518e8c19-88b2-4f35-b0b0-84fe4cb0cd16';
downloadInformation[0].files = new Array();
downloadInformation[0].files[0] = new Object();
downloadInformation[0].files[0].url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137287-x64-ndp48_f158b8233dc919e1e05eee762672afcd5d8b2904.msu';
downloadInformation[0].files[0].digest = '8Vi4Iz3JGeHgXu52JnKvzV2LKQQ=';
downloadInformation[0].files[0].fileName = 'windows10.0-kb5137287-x64-ndp48_f158b8233dc919e1e05eee762672afcd5d8b2904.msu';
downloadInformation[0].files[1] = new Object();
downloadInformation[0].files[1].url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137284-x64-ndp481_5c0042077c156198fe75e13ab56d5e8fdb854723.msu';
downloadInformation[0].files[1].fileName = 'windows10.0-kb5137284-x64-ndp481_5c0042077c156198fe75e13ab56d5e8fdb854723.msu';
`,
			wantID: "518e8c19-88b2-4f35-b0b0-84fe4cb0cd16",
			wantFiles: []msuc.DownloadFile{
				{
					FileName: "windows10.0-kb5137284-x64-ndp481_5c0042077c156198fe75e13ab56d5e8fdb854723.msu",
					URL:      "https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137284-x64-ndp481_5c0042077c156198fe75e13ab56d5e8fdb854723.msu",
				},
				{
					FileName: "windows10.0-kb5137287-x64-ndp48_f158b8233dc919e1e05eee762672afcd5d8b2904.msu",
					URL:      "https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5137287-x64-ndp48_f158b8233dc919e1e05eee762672afcd5d8b2904.msu",
				},
			},
		},
		{
			// The dialog the catalog serves without an update in it declares
			// downloadInformation all the same.
			name:    "no update",
			body:    "var downloadInformation;\nif (downloadInformation != null && downloadInformation.length > 0) {}\n",
			wantErr: "download dialog names no update",
		},
		{
			name: "no files",
			body: `downloadInformation[0] = new Object();
downloadInformation[0].updateID ='518e8c19-88b2-4f35-b0b0-84fe4cb0cd16';
downloadInformation[0].files = new Array();
`,
			wantErr: "download dialog lists no files for update 518e8c19-88b2-4f35-b0b0-84fe4cb0cd16",
		},
		{
			name: "file without url",
			body: `downloadInformation[0].updateID ='518e8c19-88b2-4f35-b0b0-84fe4cb0cd16';
downloadInformation[0].files[0] = new Object();
downloadInformation[0].files[0].fileName = 'windows10.0-kb5137287-x64-ndp48_f158b8233dc919e1e05eee762672afcd5d8b2904.msu';
`,
			wantErr: "without a name or a URL",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, files, err := msuc.ParseDownloadDialog(strings.NewReader(tt.body))
			switch {
			case tt.wantErr != "":
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("ParseDownloadDialog() error = %v, want it to contain %q", err, tt.wantErr)
				}
			case err != nil:
				t.Error("unexpected error:", err)
			default:
				if id != tt.wantID {
					t.Errorf("ParseDownloadDialog() update ID = %q, want %q", id, tt.wantID)
				}
				if diff := cmp.Diff(tt.wantFiles, files); diff != "" {
					t.Errorf("ParseDownloadDialog() files (-expected +got):\n%s", diff)
				}
			}
		})
	}
}
