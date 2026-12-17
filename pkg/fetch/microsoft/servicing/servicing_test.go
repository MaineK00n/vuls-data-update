package servicing_test

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/servicing"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name       string
		kbs        []string
		allowEmpty bool
		golden     string
		hasError   bool
	}{
		{
			// Both KBs belong to one series, so the listing is read once however
			// many members were asked for.
			name:   "series is listed once",
			kbs:    []string{"KB5033920", "KB5101004"},
			golden: "series-fetched-once",
		},
		{
			// KB5033920 is expired: the catalog no longer serves it and nothing
			// points at it but the listing. Asking for the surviving member has
			// to bring its article along, or the record goes when the listing
			// does.
			name:   "expired member is stored too",
			kbs:    []string{"KB5101004"},
			golden: "expired-member",
		},
		{
			// OS listings carry build numbers and mark previews in the title, and
			// are broken up by version headings that are not articles.
			name:   "os series carries builds",
			kbs:    []string{"KB5101649"},
			golden: "os-series",
		},
		{
			// os/windows collects unrelated one-off articles rather than a
			// series, so neither speaks for the other and there is no listing to
			// follow. Both are recorded from their own headings, including the
			// one that names no KB anywhere.
			//
			// Written both ways, since with no listing to reach them by each
			// article hangs on its own KB resolving: /help/ takes the number
			// alone, so a prefix has to be stripped whatever its case, and a bare
			// number left as it is.
			name:   "sidebar-less path keeps every article",
			kbs:    []string{"kb890175", "4519108"},
			golden: "sidebar-less",
		},
		{
			// A listing naming an article the site does not serve is not a thing
			// support.microsoft.com was observed doing — 489 listing entries
			// across os/windows-11, os/server-2008 and dotnetframework were all
			// served — so it means this crawl built the wrong URL. Skipping it
			// would leave a series short of members with the run still green,
			// which is the failure this fetcher exists to stop happening.
			name:     "listed article is not served",
			kbs:      []string{"KB5102203"},
			hasError: true,
		},
		{
			// A listing can leave its own series: os/server-2008 links to
			// os/windows-8-1/2024/01/end-of-support. That article is stored, but
			// its listing is not read, so the 8.1 series it names does not come
			// along with it.
			name:   "listing leaving the series is followed one hop",
			kbs:    []string{"KB4457984"},
			golden: "cross-series",
		},
		{
			// A listing is HTML off the network, and both ways it can point out
			// of the tree are refused. url.ResolveReference removes dot-segments
			// from the escaped path but Path is decoded, so one spelled %2e%2e
			// comes back as ".." and would write outside origin/; KB5102210's
			// listing carries one and KB5102211's redirect carries another. An
			// href naming a host rebases the target onto it, and KB5102210's
			// listing carries one of those too, pointing at a port nothing
			// answers on -- following it is a connection error, not a diff.
			name:   "a listing pointing out of the tree is refused",
			kbs:    []string{"KB5102210", "KB5102211"},
			golden: "encoded-dot-segment",
		},
		{
			// A .NET Framework update lists the updates it is made of, one per
			// .NET version, in a list of its own: after a sentence ending in a
			// period, or in a colon as KB4507419's does, and after a note whose
			// list of prerequisites is not one of them, as KB4524095's is.
			//
			// A security bulletin introduces the bulletin's updates for each
			// product in nearly the same words, and those are not read. Only a
			// .NET Framework article has its list read, which leaves out
			// MS13-099 and MS12-060 -- and an OS update listing the same way,
			// made up (KB5900119) -- but two bulletins are filed under
			// dotnetframework/troubleshooting, and the sentence has to be the
			// whole paragraph to keep them out: MS13-007 says "this update" as
			// the .NET articles do, but goes on in the same paragraph.
			//
			// The entries link to the updates' own articles, which are not
			// fetched: the sidebar is what a series is read from.
			//
			// What HTML allows reads as what it is, in two made-up articles:
			// comments in the sentence and between the entries, one holding a
			// "</ul>", and white space in the list's closing tag, with a list of
			// prerequisites after it that is not read (KB5900016); a no-break
			// space in the sentence and the last entry's closing tag left out
			// (KB5900013). A link drawn as an icon before an entry reads as
			// nothing (KB5900023); a line break or a paragraph's edge between
			// an entry's number and its description reads as a space, and what
			// a browser does not show as nothing (KB5900049); and a list parted
			// into two, each introduced the same, reads as one (KB5900055), all
			// made up as well.
			name:   "individual updates are read",
			kbs:    []string{"KB5139776", "KB4524095", "KB4507419", "KB2909158", "KB2720573", "KB2769324", "KB5900119", "KB5900016", "KB5900013", "KB5900023", "KB5900049", "KB5900055"},
			golden: "individual-updates",
		},
		{
			// Pre-2018 articles stay on /help/<KB>. There is no series to read,
			// and that is not a failure: the article is skipped, and the run
			// writes what the KB asked for alongside brings.
			name:   "non-servicing article is skipped",
			kbs:    []string{"KB923414", "KB5101649"},
			golden: "os-series",
		},
		{
			// Skipping an article is not a failure, but a run that fetched none
			// of what it was given wrote nothing, and that is.
			name:     "only a non-servicing article",
			kbs:      []string{"KB923414"},
			hasError: true,
		},
		{
			// Unless the run is one shard of several whose results the caller
			// merges, where a shard of pre-2018 articles stores nothing.
			name:       "only a non-servicing article, empty allowed",
			kbs:        []string{"KB923414"},
			allowEmpty: true,
			golden:     "non-servicing",
		},
		{
			name:     "no KB",
			kbs:      nil,
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, handler(t))
			dir := t.TempDir()
			err := servicing.Fetch(tt.kbs,
				servicing.WithHTTPClient(ts.Client()),
				servicing.WithDir(dir),
				servicing.WithRetry(0),
				servicing.WithConcurrency(2),
				servicing.WithWait(0),
				servicing.WithAllowEmpty(tt.allowEmpty),
			)
			switch {
			case err != nil && !tt.hasError:
				t.Fatalf("unexpected error. err: %v", err)
			case err == nil && tt.hasError:
				t.Fatal("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred, test passed
				return
			default:
				if err := utiltest.Diff(filepath.Join("testdata", "golden", tt.golden), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

// A list of individual updates on a .NET Framework article that is not read
// whole stops the run, and so does a section "Additional information about
// this update" with no list read under it: written without the list, the
// updates the article is made of would be reported missing on every machine
// that installed it, and nothing downstream could tell. The articles are made
// up; KB5900001's list is introduced in words Microsoft has not used.
//
// The MS12-021 bulletin heads a section the same, over a list that is not one
// to read, and is filed under visual-studio: only a .NET Framework article has
// its list read.
func TestFetchIndividualUpdatesUnread(t *testing.T) {
	const (
		noList  = "no individual updates read in"
		nested  = "a list with a list nested in an item"
		beside  = "a list with something in it beside its items, or an item not its own"
		noItems = "a list with no items of its own"
		ol      = `unexpected element after the sentence introducing a list. expected: "ul", actual: "ol"`
		outside = "a list with text outside its items"
		between = "text stands between the sentence introducing a list and the list"
		hidden  = "a list marked hidden, inside something so marked, or with something in it so marked"
		hiddenS = "the sentence introducing a list is marked hidden or holds something so marked"
		after   = "a list followed by another list with no text between them"
		entry   = `unexpected entry in a list of individual updates. expected: "<number> Description of the ... (KB<the same number>)", actual: `
	)
	for _, tt := range []struct {
		name    string
		kb      string
		wantErr string
	}{
		{name: "a list in words this does not read", kb: "KB5900001", wantErr: noList},
		// Read as it stands, a nested list's items would run into the entry
		// of the item holding it, a prerequisite say into an update's own.
		{name: "a list with a list nested in an item", kb: "KB5900004", wantErr: nested},
		{name: "a list with an ordered list nested in an item", kb: "KB5900008", wantErr: nested},
		{name: "a list with a description list nested in an item", kb: "KB5900078", wantErr: nested},
		{name: "a list with an item in a table in one of its items", kb: "KB5900081", wantErr: beside},
		// The section is known by its id alone, spelled in single quotes with
		// spaces around the "=", or by its heading alone.
		{name: "a section known by its id alone, spelled otherwise", kb: "KB5900020", wantErr: noList},
		{name: "a section known by its heading alone", kb: "KB5900046", wantErr: noList},
		// The sentence has to be the whole paragraph, the start of it too.
		{name: "a sentence with something before it in its paragraph", kb: "KB5900121", wantErr: noList},
		// Found and not read, a list stops the run whatever heads it: here a
		// heading the section is known by neither by its id nor by its text.
		{name: "a list with a list nested in an item under another heading", kb: "KB5900026", wantErr: nested},
		{name: "an ordered list after the sentence under another heading", kb: "KB5900029", wantErr: ol},
		{name: "a list with no items of its own under another heading", kb: "KB5900033", wantErr: noItems},
		{name: "a list with no items under another heading", kb: "KB5900042", wantErr: noItems},
		// Read item by item, these would leave out the update not in an item
		// of the list's own.
		{name: "a list with an item wrapped in something", kb: "KB5900036", wantErr: beside},
		{name: "a list with an update outside its items", kb: "KB5900039", wantErr: outside},
		{name: "a list with a link drawn as an icon outside its items", kb: "KB5900043", wantErr: beside},
		// Read as it stands, it would take prerequisites for updates.
		{name: "a list with a label between it and the sentence", kb: "KB5900053", wantErr: between},
		// Read as far as the first, it would leave out the second's updates.
		{name: "a list parted into two, the second not read", kb: "KB5900058", wantErr: ol},
		// So would one parted with no sentence before the second part: a list
		// after the one read with no text between them stops the run, of any
		// kind, inside something, or past what shows no text, a paragraph
		// holding only a bookmark say, or text marked hidden.
		{name: "a list directly after the list", kb: "KB5900124", wantErr: after},
		{name: "an ordered list directly after the list", kb: "KB5900127", wantErr: after},
		{name: "a description list directly after the list", kb: "KB5900130", wantErr: after},
		{name: "a list after a paragraph holding only a bookmark", kb: "KB5900133", wantErr: after},
		{name: "a list inside something after the list", kb: "KB5900136", wantErr: after},
		{name: "a list after text marked hidden", kb: "KB5900139", wantErr: after},
		// Whether the article lists what is hidden is not known.
		{name: "a list with an item marked hidden", kb: "KB5900066", wantErr: hidden},
		{name: "a list with text marked hidden in an item", kb: "KB5900069", wantErr: hidden},
		{name: "a list marked hidden", kb: "KB5900072", wantErr: hidden},
		{name: "a list inside something marked hidden", kb: "KB5900075", wantErr: hidden},
		{name: "a list after a sentence marked hidden", kb: "KB5900084", wantErr: hiddenS},
		{name: "a list after a sentence read with text marked hidden in it", kb: "KB5900087", wantErr: hiddenS},
		// Taken for no sentence, the second list would go unseen, the first
		// read keeping the section from stopping the run.
		{name: "a second list after a sentence read without text marked hidden in it", kb: "KB5900090", wantErr: hiddenS},
		// An entry not in the shape every one on record has, beside one that
		// is: what it would make an individual update of is not known. Each
		// misses one part of the shape.
		{name: "an entry with no KB in brackets", kb: "KB5900093", wantErr: entry + `"5900095 Description of the Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows Server 2022"`},
		{name: "an entry with no number before it", kb: "KB5900096", wantErr: entry + `"Description of the Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows Server 2022 (KB5900098)"`},
		{name: "an entry not a description", kb: "KB5900099", wantErr: entry + `"5900101 Install the servicing stack update first (KB5900101)"`},
		{name: "an entry going on after the KB in brackets", kb: "KB5900102", wantErr: entry + `"5900104 Description of the servicing stack update (KB5900104), to install first"`},
		{name: "an entry with something before the number", kb: "KB5900105", wantErr: entry + `"Prerequisite: 5900107 Description of the servicing stack update (KB5900107)"`},
		{name: "an entry whose number and KB differ", kb: "KB5900108", wantErr: entry + `"5900110 Description of the Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows Server 2022 (KB5900111)"`},
		{name: "an entry naming another KB as well", kb: "KB5900112", wantErr: entry + `"5900114 Description of the Cumulative Update replacing KB5900115 for .NET Framework 3.5 and 4.8.1 for Windows Server 2022 (KB5900114)"`},
		{name: "an item with no text, a link drawn as an icon", kb: "KB5900116", wantErr: entry + `""`},
		{name: "a list read", kb: "KB5139776"},
		// A list after text, a label say, is that text's, and one past the end
		// of the parent of the list read, in the page's footer say, is not the
		// article's.
		{name: "a list after a label after the list", kb: "KB5900142"},
		{name: "a list past the end of the parent of the list", kb: "KB5900145"},
		{name: "a bulletin under the same heading", kb: "KB2651019"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, handler(t))
			err := servicing.Fetch([]string{tt.kb},
				servicing.WithHTTPClient(ts.Client()),
				servicing.WithDir(t.TempDir()),
				servicing.WithRetry(0),
				servicing.WithConcurrency(2),
				servicing.WithWait(0),
			)
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("unexpected error. err: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("Fetch() error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// TestFetchRetriesThrottle covers the 403 support.microsoft.com answers with
// when it decides a client is asking too often. The default retry policy stops
// at 429 and 5xx, so without 403 among them the first throttle would end a
// crawl that is thousands of requests long.
func TestFetchRetriesThrottle(t *testing.T) {
	for _, tt := range []struct {
		name     string
		retry    int
		golden   string
		hasError bool
	}{
		// The tree has to come out whole: a throttle that is retried away must
		// leave no trace, and asserting only that Fetch returned nil would pass
		// even if nothing had been stored.
		{name: "throttled once, retried", retry: 2, golden: "os-series"},
		// Throttling that outlasts the retries fails the run rather than
		// committing a tree with articles silently missing from it.
		{name: "throttled once, no retries left", retry: 0, hasError: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			throttled := map[string]bool{}

			inner := handler(t)
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				first := !throttled[r.URL.Path]
				throttled[r.URL.Path] = true
				mu.Unlock()

				if first && strings.Contains(r.URL.Path, "/servicing/") {
					w.WriteHeader(http.StatusForbidden)
					return
				}
				inner(w, r)
			}))
			dir := t.TempDir()
			err := servicing.Fetch([]string{"KB5101649"},
				servicing.WithHTTPClient(ts.Client()),
				servicing.WithDir(dir),
				servicing.WithRetry(tt.retry),
				servicing.WithConcurrency(1),
				servicing.WithWait(0),
			)
			switch {
			case err != nil && !tt.hasError:
				t.Fatalf("unexpected error. err: %v", err)
			case err == nil && tt.hasError:
				t.Fatal("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred, test passed
				return
			default:
				if err := utiltest.Diff(filepath.Join("testdata", "golden", tt.golden), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

// handler serves the fixture tree the way support.microsoft.com serves the real
// one: /help/<KB> redirects to a canonical article path, and everything else is
// an article.
func handler(t *testing.T) http.HandlerFunc {
	t.Helper()

	bs, err := os.ReadFile(filepath.Join("testdata", "fixtures", "happy", "redirects.json"))
	if err != nil {
		t.Fatalf("read redirects. err: %v", err)
	}
	var redirects map[string]string
	if err := json.Unmarshal(bs, &redirects); err != nil {
		t.Fatalf("unmarshal redirects. err: %v", err)
	}

	return func(w http.ResponseWriter, r *http.Request) {
		if kb, ok := strings.CutPrefix(r.URL.Path, "/help/"); ok {
			to, ok := redirects[kb]
			if !ok {
				http.NotFound(w, r)
				return
			}
			if to == r.URL.Path {
				// Stays on /help/, as Microsoft does for older articles.
				_, _ = w.Write([]byte("<html><body></body></html>"))
				return
			}
			http.Redirect(w, r, to, http.StatusFound)
			return
		}

		// support.microsoft.com serves the same article under DotNetFramework
		// and dotnetframework; the fixtures are stored once, so the lookup has
		// to fold case the way the site does.
		bs, err := os.ReadFile(filepath.Join("testdata", "fixtures", "happy", strings.ToLower(filepath.Clean(r.URL.Path))+".html"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(bs)
	}
}
