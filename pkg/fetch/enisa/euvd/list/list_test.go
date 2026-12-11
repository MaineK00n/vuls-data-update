package list_test

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/enisa/euvd/list"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	type args struct {
		opts []list.Option
	}
	tests := []struct {
		name     string
		fixture  string
		args     args
		hasError bool
	}{
		{
			name:    "happy",
			fixture: "happy",
			args: args{
				opts: []list.Option{list.WithConcurrency(1), list.WithWait(0)},
			},
		},
		{
			// Served the happy list, which catching up alone would fetch
			// whole.
			name:    "zero concurrency",
			fixture: "happy",
			args: args{
				opts: []list.Option{list.WithConcurrency(0)},
			},
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch path.Base(r.URL.Path) {
				case "search":
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", tt.fixture, fmt.Sprintf("%s_%s.json", r.URL.Query().Get("page"), r.URL.Query().Get("size"))))
				default:
					http.NotFound(w, r)
				}
			}))
			dir := t.TempDir()
			opts := append([]list.Option{list.WithHTTPClient(ts.Client()), list.WithDir(dir)}, tt.args.opts...)
			err := list.Fetch(opts...)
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

// The goroutines page through the list in parallel, each taking every
// concurrency-th page. Paging has to request every page exactly once: one
// requested twice is another one never requested, and its items never
// written. Catching up then asks for page 0 once more, and stops there, as
// nothing changed: its first entry is as paging wrote it, and the second has
// another dateUpdated, so it is below the entries tied with the first.
//
// A few pages are enough. A page going astray needs two goroutines to build
// their URL at the same instant, which this many pages rarely does, but the
// race detector reports the unsynchronized access whenever it happens at all,
// and the tests run under -race.
func TestFetch_concurrent(t *testing.T) {
	const pages = 20

	var mu sync.Mutex
	requested := make(map[int]int)
	ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch path.Base(r.URL.Path) {
		case "search":
			p, err := strconv.Atoi(r.URL.Query().Get("page"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			mu.Lock()
			requested[p]++
			mu.Unlock()

			if p >= pages {
				if _, err := fmt.Fprintf(w, `{"items":[],"total":%d}`, 2*pages); err != nil {
					http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				}
				return
			}
			if _, err := fmt.Fprintf(w, `{"items":[{"id":"EUVD-2025-%[1]d","dateUpdated":"%[1]d"},{"id":"EUVD-2025-%[2]d","dateUpdated":"%[2]d"}],"total":%[3]d}`, 100000+2*p, 100000+2*p+1, 2*pages); err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			}
		default:
			http.NotFound(w, r)
		}
	}))

	dir := t.TempDir()
	if err := list.Fetch(list.WithHTTPClient(ts.Client()), list.WithDir(dir), list.WithConcurrency(5), list.WithWait(0)); err != nil {
		t.Fatal("unexpected error:", err)
	}

	mu.Lock()
	defer mu.Unlock()
	for p := range pages {
		want := 1
		if p == 0 {
			want = 2
		}
		if requested[p] != want {
			t.Errorf("page %d: requested %d times, want %d", p, requested[p], want)
		}
		for _, i := range []int{2 * p, 2*p + 1} {
			if _, err := os.Stat(filepath.Join(dir, "2025", fmt.Sprintf("EUVD-2025-%d.json", 100000+i))); err != nil {
				t.Errorf("page %d: item not written: %v", p, err)
			}
		}
	}
}

// The list changes while a fetch pages through it: an update moves an entry
// to the top. Every entry the list holds once the fetch is done is written,
// as of its last update, or the fetch warns.
func TestFetch_shift(t *testing.T) {
	// Pages 0 to 3, and the empty page 4 that ends paging. Paging with one
	// goroutine, the first five pages served page through the list, and the
	// ones after them catch up.
	const n = 350
	id := func(i int) string { return fmt.Sprintf("EUVD-2025-%d", 100000+i) }

	// The warning a fetch logs when the total falls: an entry deleted may
	// hide another missing from the count.
	const fell = "EUVD List entries may be missing: a page reported a lower total"

	tests := []struct {
		name       string
		change     func(u *upstream, served int)
		warn       string // how the warning the fetch logs starts, if it logs one
		incomplete bool   // the fetch may miss an entry, so what it wrote is not compared
	}{
		{
			name: "unchanged",
		},
		{
			name: "updated on a page fetched already",
			change: func(u *upstream, served int) {
				if served == 1 {
					u.update(id(10))
				}
			},
		},
		{
			name: "updated on a page not fetched yet",
			change: func(u *upstream, served int) {
				if served == 1 {
					u.update(id(150))
				}
			},
		},
		{
			name: "published",
			change: func(u *upstream, served int) {
				if served == 1 {
					u.publish("EUVD-2025-200000")
				}
			},
		},
		{
			// Nothing crosses onto a page fetched already, but the fetch
			// cannot tell, so it warns all the same.
			name: "deleted on a page not fetched yet",
			change: func(u *upstream, served int) {
				if served == 1 {
					u.remove(id(250))
				}
			},
			warn: fell,
		},
		{
			// The entry first on the next page crosses onto the one fetched,
			// and is missed. The deleted entry was written, so the count
			// does not show it.
			name: "deleted on a page fetched already",
			change: func(u *upstream, served int) {
				if served == 1 {
					u.remove(id(50))
				}
			},
			warn:       fell,
			incomplete: true,
		},
		{
			// The total rises before it falls: the fall shows against the
			// highest total before it, not against the first.
			name: "published, then deleted on a page fetched already",
			change: func(u *upstream, served int) {
				switch served {
				case 1:
					u.publish("EUVD-2025-200000")
				case 2:
					u.remove(id(50))
				}
			},
			warn:       fell,
			incomplete: true,
		},
		{
			// Paging fetches an entry updated before it, and one it fetched
			// earlier is updated after, in the same second: the list orders
			// entries tied on dateUpdated by ID descending, so that one
			// comes below the first, here first on the page after it when
			// catching up. Catching up reads on through the entries tied
			// with the first entry as paging wrote it.
			name: "tied with an entry paging fetched",
			change: func(u *upstream, served int) {
				switch served {
				case 1:
					// Updated before paging fetches page 1, and carried down
					// onto it by the 150 updated after it.
					u.update(id(300))
					for i := 100; i < 250; i++ {
						u.update(id(i))
					}
				case 2:
					// The ones paging fetched above it on page 1 updated
					// again, and one it fetched on page 0 tied with it.
					for i := 100; i < 150; i++ {
						u.update(id(i))
					}
					u.tie(id(50), id(300))
				case 5:
					// Enough updated after paging to carry the two down to
					// either side of the boundary between pages 1 and 2.
					for i := 301; i < n; i++ {
						u.update(id(i))
					}
				}
			},
		},
		{
			// Catching up reads two pages, and the list shifts down between
			// them: what was last on the first is first on the second.
			name: "updated while catching up",
			change: func(u *upstream, served int) {
				switch served {
				case 1:
					for i := 200; i < n; i++ {
						u.update(id(i))
					}
				case 6:
					u.update(id(120))
				}
			},
		},
		{
			// Catching up reads four pages, and the entry first on the first
			// is updated again between them, staying first: page 0 read
			// again shows it.
			name: "updated at the top while catching up",
			change: func(u *upstream, served int) {
				switch served {
				case 4:
					for i := range 300 {
						u.update(id(i))
					}
				case 7:
					u.update(u.entries[0].ID)
				}
			},
		},
		{
			// Between the first two pages a catch-up reads, an entry on the
			// first is deleted and another published, and then the rest of
			// the first page and the entry first on the second are updated.
			// That entry crosses onto the first page, but what crosses onto
			// the second is the one published, which it never read, so no
			// entry comes twice, and the total holds. Page 0 read again
			// shows the list changed.
			name: "updated past one published while catching up",
			change: func(u *upstream, served int) {
				switch served {
				case 4:
					for i := range 300 {
						u.update(id(i))
					}
				case 6:
					u.remove(id(250))
					u.publish("EUVD-2025-200000")
					for _, e := range slices.Clone(u.entries[1:100]) {
						u.update(e.ID)
					}
					u.update(id(199))
				}
			},
		},
		{
			// 150 entries updated in one second fill page 0, and between the
			// second and the third pages a catch-up reads, an entry on the
			// third is updated in the same second. Its ID is lower than
			// theirs, so the list puts it below them, onto the second page:
			// page 0 reads the same again, and the total holds, but the
			// entry last on the second page comes again on the third.
			name: "updated into a burst while catching up",
			change: func(u *upstream, served int) {
				switch served {
				case 4:
					u.update(id(150))
					for i := range 100 {
						u.update(id(i))
					}
					var ids []string
					for i := 200; i < n; i++ {
						ids = append(ids, id(i))
					}
					u.burst(ids...)
				case 7:
					u.tie(id(150), id(200))
				}
			},
		},
		{
			// Catching up reads four pages, and an entry on the second is
			// deleted between the second and the third: what was first on
			// the third is last on the second, and missed. Page 0 reads the
			// same again, but the total fell. The next catch-up reads past
			// the entries the first wrote, to the first one as paging wrote
			// it. The fetch warns, as the total fell, though nothing is
			// missing.
			name: "deleted while catching up",
			change: func(u *upstream, served int) {
				switch served {
				case 4:
					for i := range 300 {
						u.update(id(i))
					}
				case 7:
					u.remove(u.entries[150].ID)
				}
			},
			warn: fell,
		},
		{
			// As above, and once the first catch-up is done, 101 entries
			// are published, carrying the one it missed below the ones it
			// wrote.
			name: "deleted while catching up, then carried down",
			change: func(u *upstream, served int) {
				switch served {
				case 4:
					for i := range 300 {
						u.update(id(i))
					}
				case 7:
					u.remove(u.entries[150].ID)
				case 10:
					for i := range 101 {
						u.publish(fmt.Sprintf("EUVD-2025-%d", 200000+i))
					}
				}
			},
			warn: fell,
		},
		{
			name: "keeps changing while catching up",
			change: func(u *upstream, served int) {
				if served == 1 || served > 5 {
					for range 150 {
						u.update(u.entries[len(u.entries)-1].ID)
					}
				}
			},
			warn:       "EUVD List kept changing while catching up",
			incomplete: true,
		},
		{
			// Not through an update, so not to the top: as an order not
			// stable among entries tied on dateUpdated would.
			name: "shifted onto a page fetched already",
			change: func(u *upstream, served int) {
				if served == 2 {
					u.move(id(250), 150)
				}
			},
			warn:       "EUVD List entries are missing",
			incomplete: true,
		},
		{
			// Held to the total paging ended with, the count would take the
			// entry published after paging for the one missing. It is held
			// to the total the last catch-up saw.
			name: "shifted onto a page fetched already, then published",
			change: func(u *upstream, served int) {
				switch served {
				case 2:
					u.move(id(250), 150)
				case 5:
					u.publish("EUVD-2025-200000")
				}
			},
			warn:       "EUVD List entries are missing",
			incomplete: true,
		},
		{
			// As above, but an entry written is deleted after paging: the
			// count comes out right, as the deleted one makes up for the one
			// missing, but the total fell.
			name: "shifted onto a page fetched already, then deleted",
			change: func(u *upstream, served int) {
				switch served {
				case 2:
					u.move(id(250), 150)
				case 5:
					u.remove(id(10))
				}
			},
			warn:       fell,
			incomplete: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := &upstream{sent: make(map[string]list.Item), removed: make(map[string]list.Item), change: tt.change}
			for i := range n {
				u.entries = append(u.entries, list.Item{ID: id(i), DateUpdated: fmt.Sprintf("initial %d", i)})
			}
			ts := httptest.NewTestServer(t, u)

			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			dir := t.TempDir()
			if err := list.Fetch(list.WithHTTPClient(ts.Client()), list.WithDir(dir), list.WithConcurrency(1), list.WithWait(0)); err != nil {
				t.Fatal("unexpected error:", err)
			}

			if tt.warn == "" {
				if strings.Contains(logs.String(), "level=WARN") {
					t.Errorf("unexpected warning:\n%s", logs.String())
				}
			} else if want := `level=WARN msg="` + tt.warn; !strings.Contains(logs.String(), want) {
				t.Errorf("logs do not contain %q:\n%s", want, logs.String())
			}
			if tt.incomplete {
				return
			}

			// The list as it ends, every entry as of its last update, and
			// the entries it lost after serving them, as served last.
			want := t.TempDir()
			u.mu.Lock()
			defer u.mu.Unlock()
			for _, e := range slices.Concat(u.entries, slices.Collect(maps.Values(u.removed))) {
				if err := util.Write(filepath.Join(want, "2025", fmt.Sprintf("%s.json", e.ID)), e); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}
			if err := utiltest.Diff(want, dir); err != nil {
				t.Error("unexpected error:", err)
			}
		})
	}
}

// upstream serves the search API from a list it keeps newest dateUpdated
// first, as the real one does, and has change alter the list after each page
// it serves, as updates upstream do while a fetch pages through it.
type upstream struct {
	mu      sync.Mutex
	entries []list.Item          // newest dateUpdated first
	sent    map[string]list.Item // every entry served, as served last
	removed map[string]list.Item // the entries removed after being served, as served last
	clock   int                  // counts the updates, to give each a dateUpdated of its own
	served  int                  // the pages served so far
	change  func(u *upstream, served int)
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if path.Base(r.URL.Path) != "search" {
		http.NotFound(w, r)
		return
	}
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	size, err := strconv.Atoi(r.URL.Query().Get("size"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	u.mu.Lock()
	defer u.mu.Unlock()

	items := []list.Item{}
	if lo := page * size; lo < len(u.entries) {
		items = u.entries[lo:min(lo+size, len(u.entries))]
	}
	if err := json.MarshalWrite(w, struct {
		Items []list.Item `json:"items"`
		Total int         `json:"total"`
	}{Items: items, Total: len(u.entries)}); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	for _, e := range items {
		u.sent[e.ID] = e
	}

	u.served++
	if u.change != nil {
		u.change(u, u.served)
	}
}

func (u *upstream) index(id string) int {
	return slices.IndexFunc(u.entries, func(e list.Item) bool { return e.ID == id })
}

// update gives an entry a new dateUpdated, which moves it to the top.
func (u *upstream) update(id string) {
	i := u.index(id)
	e := u.entries[i]
	u.clock++
	e.DateUpdated = fmt.Sprintf("update %d", u.clock)
	u.entries = slices.Insert(slices.Delete(u.entries, i, i+1), 0, e)
}

// publish adds an entry, at the top.
func (u *upstream) publish(id string) {
	u.clock++
	u.entries = slices.Insert(u.entries, 0, list.Item{ID: id, DateUpdated: fmt.Sprintf("update %d", u.clock)})
}

// remove deletes an entry.
func (u *upstream) remove(id string) {
	if e, ok := u.sent[id]; ok {
		u.removed[id] = e
	}
	i := u.index(id)
	u.entries = slices.Delete(u.entries, i, i+1)
}

// move puts an entry at index to, leaving its dateUpdated as it is.
func (u *upstream) move(id string, to int) {
	i := u.index(id)
	e := u.entries[i]
	u.entries = slices.Insert(slices.Delete(u.entries, i, i+1), to, e)
}

// tie gives an entry the dateUpdated of another with a higher ID, and puts it
// right below that one, as the list orders entries tied on dateUpdated by ID
// descending.
func (u *upstream) tie(id, with string) {
	i := u.index(id)
	e := u.entries[i]
	u.entries = slices.Delete(u.entries, i, i+1)
	j := u.index(with)
	e.DateUpdated = u.entries[j].DateUpdated
	u.entries = slices.Insert(u.entries, j+1, e)
}

// burst gives entries one new dateUpdated, as updates in one second get, and
// puts them at the top, ordered by ID descending, as the list orders entries
// tied on dateUpdated.
func (u *upstream) burst(ids ...string) {
	u.clock++
	es := make([]list.Item, 0, len(ids))
	for _, id := range ids {
		i := u.index(id)
		e := u.entries[i]
		e.DateUpdated = fmt.Sprintf("update %d", u.clock)
		es = append(es, e)
		u.entries = slices.Delete(u.entries, i, i+1)
	}
	slices.SortFunc(es, func(a, b list.Item) int { return strings.Compare(b.ID, a.ID) })
	u.entries = slices.Concat(es, u.entries)
}
