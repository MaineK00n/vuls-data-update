package servicing_test

import (
	"bytes"
	"encoding/json/v2"
	"io/fs"
	"log/slog"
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
			// product in nearly the same words, and those are not read: MS13-099
			// says "this security update", and MS12-060 says "this update" as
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
			// (KB5900013). An item with no text, a link drawn as an icon, is
			// kept as an empty entry, for extract to report (KB5900023), and a
			// line break or a paragraph's edge between an entry's number and
			// its description reads as a space and what a browser does not
			// show as nothing (KB5900049), and a list parted
			// into two, each introduced the same, reads as one (KB5900055), all
			// made up as well.
			name:   "individual updates are read",
			kbs:    []string{"KB5139776", "KB4524095", "KB4507419", "KB2909158", "KB2720573", "KB5900016", "KB5900013", "KB5900023", "KB5900049", "KB5900055"},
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

// A .NET Framework article that heads a section "Additional information about
// this update" and has no list read under it is reported: left unread, the
// updates it is made of are reported missing on every machine that installed
// it, and nothing downstream can tell. KB5900001 is made up, its list
// introduced in words Microsoft has not used.
//
// The MS12-021 bulletin heads a section the same, over a list that is not one
// to read, and is filed under visual-studio: what is reported is only a .NET
// Framework article.
func TestFetchIndividualUpdatesUnread(t *testing.T) {
	for _, tt := range []struct {
		name    string
		kb      string
		wantLog bool
	}{
		{name: "a list in words this does not read", kb: "KB5900001", wantLog: true},
		// Read as it stands, a nested list's items would run into the entry
		// of the item holding it, a prerequisite say into an update's own.
		{name: "a list with a list nested in an item", kb: "KB5900004", wantLog: true},
		{name: "a list with an ordered list nested in an item", kb: "KB5900008", wantLog: true},
		{name: "a list with a description list nested in an item", kb: "KB5900078", wantLog: true},
		{name: "a list with an item in a table in one of its items", kb: "KB5900081", wantLog: true},
		// The section is known by its id alone, spelled in single quotes with
		// spaces around the "=", or by its heading alone.
		{name: "a section known by its id alone, spelled otherwise", kb: "KB5900020", wantLog: true},
		{name: "a section known by its heading alone", kb: "KB5900046", wantLog: true},
		// Found and not read, a list is reported whatever heads it: here a
		// heading the section is known by neither by its id nor by its text.
		{name: "a list with a list nested in an item under another heading", kb: "KB5900026", wantLog: true},
		{name: "an ordered list after the sentence under another heading", kb: "KB5900029", wantLog: true},
		{name: "a list with no items of its own under another heading", kb: "KB5900033", wantLog: true},
		{name: "a list with no items under another heading", kb: "KB5900042", wantLog: true},
		// Read item by item, these would leave out the update not in an item
		// of the list's own.
		{name: "a list with an item wrapped in something", kb: "KB5900036", wantLog: true},
		{name: "a list with an update outside its items", kb: "KB5900039", wantLog: true},
		{name: "a list with a link drawn as an icon outside its items", kb: "KB5900043", wantLog: true},
		// Read as it stands, it would take prerequisites for updates.
		{name: "a list with a label between it and the sentence", kb: "KB5900053", wantLog: true},
		// Read as far as the first, it would leave out the second's updates.
		{name: "a list parted into two, the second not read", kb: "KB5900058", wantLog: true},
		// Whether the article lists what is hidden is not known.
		{name: "a list with an item marked hidden", kb: "KB5900066", wantLog: true},
		{name: "a list with text marked hidden in an item", kb: "KB5900069", wantLog: true},
		{name: "a list marked hidden", kb: "KB5900072", wantLog: true},
		{name: "a list inside something marked hidden", kb: "KB5900075", wantLog: true},
		{name: "a list after a sentence marked hidden", kb: "KB5900084", wantLog: true},
		{name: "a list after a sentence read with text marked hidden in it", kb: "KB5900087", wantLog: true},
		// Taken for no sentence, the second list would go unseen, the first
		// read keeping the section from being reported.
		{name: "a second list after a sentence read without text marked hidden in it", kb: "KB5900090", wantLog: true},
		{name: "a list read", kb: "KB5139776", wantLog: false},
		{name: "a bulletin under the same heading", kb: "KB2651019", wantLog: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			ts := httptest.NewTestServer(t, handler(t))
			dir := t.TempDir()
			if err := servicing.Fetch([]string{tt.kb},
				servicing.WithHTTPClient(ts.Client()),
				servicing.WithDir(dir),
				servicing.WithRetry(0),
				servicing.WithConcurrency(2),
				servicing.WithWait(0),
			); err != nil {
				t.Fatalf("unexpected error. err: %v", err)
			}

			if got := strings.Contains(logs.String(), "a list of individual updates is left unread"); got != tt.wantLog {
				t.Errorf("warning logged = %v, want %v, log:\n%s", got, tt.wantLog, logs.String())
			}

			// A list left unread is not read in part either.
			if tt.wantLog {
				if err := filepath.WalkDir(filepath.Join(dir, "raw"), func(p string, d fs.DirEntry, err error) error {
					if err != nil || d.IsDir() {
						return err
					}
					bs, err := os.ReadFile(p)
					if err != nil {
						return err
					}
					if bytes.Contains(bs, []byte(`"individual_updates"`)) {
						t.Errorf("individual updates written from a list left unread: %s", p)
					}
					return nil
				}); err != nil {
					t.Fatal("unexpected error:", err)
				}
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
