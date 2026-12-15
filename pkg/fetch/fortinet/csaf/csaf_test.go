package csaf_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/fortinet/csaf"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	type args struct {
		args []string
	}
	tests := []struct {
		name string
		args args
		// seed is a fixture directory laid into the output directory before the
		// fetch, standing in for the advisories a previous run left there.
		seed string
		// status answers the named request with a status code instead of a
		// fixture.
		status   map[string]int
		hasError bool
		// wantErr, if set, is a part of the error's message.
		wantErr string
	}{
		{
			name: "happy",
			args: args{
				args: []string{"FG-IR-25-756"},
			},
		},
		{
			// The fetch sweeps the output directory before it writes, so an
			// advisory that resolves to nothing leaves nothing behind -- not even
			// what was there before. Putting the rest back is the caller's job.
			// FG-IR-21-173 is fetched alongside, as a run that writes nothing at
			// all fails.
			name: "sweep",
			args: args{
				args: []string{"FG-IR-23-424=Improper authentication following read-only user login", "FG-IR-21-173"},
			},
			seed: "seed",
		},
		{
			// The title comes with the ID for an advisory no CSAF is held for,
			// and no CVRF is served: the fetch has to resolve it off the
			// argument alone.
			name: "given-title",
			args: args{
				args: []string{"FG-IR-25-756=Authenticated Heap Overflow in SSL-VPN bookmarks"},
			},
		},
		{
			// Two mentions of one advisory can carry two titles, so the fetch says
			// so rather than picking one of them.
			name: "duplicate-id",
			args: args{
				args: []string{"FG-IR-25-756=Authenticated Heap Overflow in SSL-VPN bookmarks", "FG-IR-25-756"},
			},
			hasError: true,
		},
		{
			// Fortinet writes its IDs in upper case. One typed in lower case names
			// the same advisory, and must not be told it tracks a different one.
			name: "lowercase-id",
			args: args{
				args: []string{"fg-ir-25-756=Authenticated Heap Overflow in SSL-VPN bookmarks"},
			},
		},
		{
			name: "no-id",
			args: args{
				args: []string{"=Authenticated Heap Overflow in SSL-VPN bookmarks"},
			},
			hasError: true,
		},
		{
			// An ID mistyped after its year still reads as an advisory from 2025,
			// so resolving to nothing it would be reported as a CSAF to look for.
			// The whole ID is checked before anything is fetched instead.
			name: "malformed-id",
			args: args{
				args: []string{"FG-IR-25-756X=Authenticated Heap Overflow in SSL-VPN bookmarks"},
			},
			hasError: true,
			wantErr:  `unexpected argument. expected: "FG-IR-yy-n[=<title>]", actual: "FG-IR-25-756X=Authenticated Heap Overflow in SSL-VPN bookmarks"`,
		},
		{
			// Only the advisories of 2012 and 2013 carry the year in three
			// digits, so FG-IR-025-756 is an ID mistyped, not a legacy one.
			name: "malformed-year",
			args: args{
				args: []string{"FG-IR-025-756=Authenticated Heap Overflow in SSL-VPN bookmarks"},
			},
			hasError: true,
			wantErr:  `unexpected argument. expected: "FG-IR-yy-n[=<title>]", actual: "FG-IR-025-756=Authenticated Heap Overflow in SSL-VPN bookmarks"`,
		},
		{
			// The number after the year runs to four digits once three are used
			// up, as FG-IR-25-1142's does, and the check on the ID lets it by.
			name: "four-digit-id",
			args: args{
				args: []string{"FG-IR-25-1142=SQLi in administrative interface"},
			},
		},
		{
			name: "invalid-csaf",
			args: args{
				args: []string{"FG-IR-25-771"},
			},
		},
		{
			// No CSAF answers to any name the title yields of an advisory
			// numbered before 2024, when many carry none. That is not an error;
			// the advisory is skipped and the caller keeps what it holds, while
			// the advisory fetched alongside is written.
			name: "not-found",
			args: args{
				args: []string{"FG-IR-23-424=Improper authentication following read-only user login", "FG-IR-25-756"},
			},
		},
		{
			// From 2024 on every advisory carries a CSAF but those listed as
			// carrying none, so no CSAF answering to the names asked for means a
			// name got wrong, and the run fails -- once every advisory has been
			// asked for, naming each that resolved to nothing. FG-IR-24-437 comes
			// with its title and resolves to nothing under the CVRF's title as
			// well. FG-IR-25-756 is fetched alongside, so that it is not the
			// empty run that fails.
			name: "not-found-recent",
			args: args{
				args: []string{"FG-IR-24-437=SQL injection in forward module", "FG-IR-25-771", "FG-IR-25-756"},
			},
			hasError: true,
			wantErr:  `no CSAF found for ["FG-IR-24-437" "FG-IR-25-771"]`,
		},
		{
			// An advisory that fails to fetch fails the run too, and the advisories
			// from 2024 on that resolved to nothing are named beside it, so that
			// neither waits for the other to be fixed.
			name: "not-found-recent-and-failed",
			args: args{
				args: []string{"FG-IR-24-437", "FG-IR-25-756=Authenticated Heap Overflow in SSL-VPN bookmarks"},
			},
			status:   map[string]int{"csaf_authenticated-heap-overflow-in-ssl-vpn-bookmarks_fg-ir-25-756.json": http.StatusServiceUnavailable},
			hasError: true,
			wantErr:  "unexpected HTTP status 503 Service Unavailable\nno CSAF found for [\"FG-IR-24-437\"]",
		},
		{
			// An advisory that fails does not stop the others, and the error names
			// every one that failed, not only the first.
			name: "failed-twice",
			args: args{
				args: []string{"FG-IR-24-437=SQL injection in forward module", "FG-IR-25-756=Authenticated Heap Overflow in SSL-VPN bookmarks"},
			},
			status: map[string]int{
				"csaf_sql-injection-in-forward-module_fg-ir-24-437.json":                  http.StatusServiceUnavailable,
				"csaf_authenticated-heap-overflow-in-ssl-vpn-bookmarks_fg-ir-25-756.json": http.StatusServiceUnavailable,
			},
			hasError: true,
			wantErr:  "2 of 2 advisories failed",
		},
		{
			// A title given with the ID may be one the advisory has since been
			// renamed from, its CSAF moved to the name the new title yields.
			// Before an advisory from 2024 on is taken as missing, it is asked
			// for under the title its CVRF carries now.
			name: "stale-title",
			args: args{
				args: []string{"FG-IR-25-756=Heap Overflow in SSL-VPN bookmarks"},
			},
		},
		{
			// An advisory from 2024 on that is listed as carrying no CSAF is
			// skipped as an older one is, and the advisory fetched alongside is
			// written.
			name: "not-found-no-csaf",
			args: args{
				args: []string{"FG-IR-25-501=OS command injections via GET request parameter", "FG-IR-25-756"},
			},
		},
		{
			// Skipping an advisory is not an error, but a run that fetched none
			// of what it was given wrote nothing, and that is.
			name: "nothing-fetched",
			args: args{
				args: []string{"FG-IR-23-424=Improper authentication following read-only user login"},
			},
			hasError: true,
			wantErr:  "no file written under",
		},
		{
			// Fortinet encodes its titles twice in XML, so one level of entities
			// outlives the parse. The name is built from the title itself, not
			// from what the leftover "&amp;" would spell.
			name: "encoded-title",
			args: args{
				args: []string{"FG-IR-25-756"},
			},
		},
		{
			// A CSAF is named after its title, so a title holding nothing
			// alphanumeric names nothing there is to fetch.
			name: "unnameable-title",
			args: args{
				args: []string{"FG-IR-25-756"},
			},
			hasError: true,
		},
		{
			// Fortinet answers an ID it has no advisory for with a CVRF skeleton
			// carrying an empty title, not a 404. That is the caller naming an
			// advisory that does not exist, so say so.
			name: "unknown-id",
			args: args{
				args: []string{"FG-IR-99-999"},
			},
			hasError: true,
		},
		{
			// Fortinet answers 422 for an ID it will not route, which the nine
			// FG-IR-0yy-nnn advisories are. They are real, so they are skipped,
			// and the advisory fetched alongside is still written.
			name: "unprocessable-cvrf",
			args: args{
				args: []string{"FG-IR-012-001", "FG-IR-25-756"},
			},
			status: map[string]int{"FG-IR-012-001": http.StatusUnprocessableEntity},
		},
		{
			// The name carrying the ID leaves no room for another advisory to
			// own it, so a file answering to it that tracks a different one means
			// upstream contradicts itself. FG-IR-21-173 is fetched alongside, so
			// a fetch that skipped the mismatch instead would succeed.
			name: "id-mismatch",
			args: args{
				args: []string{"FG-IR-25-756", "FG-IR-21-173"},
			},
			hasError: true,
		},
		{
			// A listed name is held to the same check: the file listed for
			// FG-IR-25-667 tracks another advisory.
			name: "id-mismatch-listed",
			args: args{
				args: []string{"FG-IR-25-667", "FG-IR-21-173"},
			},
			hasError: true,
		},
		{
			// The one advisory whose CSAF answers to the title-only name, and
			// to no name carrying its ID.
			name: "title-only-listed",
			args: args{
				args: []string{"FG-IR-21-173"},
			},
		},
		{
			// Every other advisory leaves that name alone. It is keyed on the
			// title alone and titles repeat, so a file answering to it belongs to
			// whichever advisory holds it: csaf_os-command-injection.json, the
			// name FG-IR-21-120's title yields, holds FG-IR-24-061's CSAF.
			// FG-IR-21-120 is numbered before 2024, so resolving to nothing skips
			// it rather than failing the run. FG-IR-21-173, the one listed, is
			// fetched alongside, as a run that writes nothing at all fails.
			name: "title-only-unlisted",
			args: args{
				args: []string{"FG-IR-21-120=OS command injection", "FG-IR-21-173"},
			},
		},
		{
			// Fortinet drops an apostrophe from the name rather than breaking
			// the word at it: "doesn't" names ...doesnt..., not ...doesn-t....
			name: "apostrophe-title",
			args: args{
				args: []string{"FG-IR-22-381"},
			},
		},
		{
			// A CSAF that kept the name of an earlier title: the current title,
			// "Request smuggling attack in FortiOS", names nothing, and the
			// listed name, ...in-fortios-gui..., is asked for next.
			name: "renamed",
			args: args{
				args: []string{"FG-IR-25-667"},
			},
		},
		{
			// A title that comes with the ID does not name a renamed CSAF either,
			// and the listed name is asked for after it the same way.
			name: "renamed-given-title",
			args: args{
				args: []string{"FG-IR-25-667=Request smuggling attack in FortiOS"},
			},
		},
		{
			// Should Fortinet publish a listed CSAF under the name its current
			// title yields and leave the old file in place, as it did for the
			// title-only files, the current one is read. The old file here is
			// the version the raw held on 2026-02-11, under the earlier title.
			name: "renamed-republished",
			args: args{
				args: []string{"FG-IR-25-667"},
			},
		},
		{
			// A derived name that fails other than with a 404 fails the fetch
			// rather than handing over to the listed name, which may hold an
			// older version. FG-IR-21-173 is fetched alongside, so a fetch that
			// skipped instead would succeed.
			name: "renamed-derived-error",
			args: args{
				args: []string{"FG-IR-25-667", "FG-IR-21-173"},
			},
			status:   map[string]int{"csaf_request-smuggling-attack-in-fortios_fg-ir-25-667.json": http.StatusInternalServerError},
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixtures := filepath.Join("testdata", "fixtures", tt.name)

			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				name, contentType := func() (string, string) {
					if rest, ok := strings.CutPrefix(r.URL.Path, "/psirt/cvrf/"); ok {
						return rest, "application/xml"
					}
					return path.Base(r.URL.Path), "application/json"
				}()

				if code, ok := tt.status[name]; ok {
					w.WriteHeader(code)
					return
				}

				bs, err := os.ReadFile(filepath.Join(fixtures, name))
				if err != nil {
					http.NotFound(w, r)
					return
				}

				w.Header().Set("Content-Type", contentType)
				_, _ = w.Write(bs)
			}))
			dir := t.TempDir()
			if tt.seed != "" {
				if err := os.CopyFS(dir, os.DirFS(filepath.Join(fixtures, tt.seed))); err != nil {
					t.Fatal("seed error:", err)
				}
			}

			err := csaf.Fetch(tt.args.args, csaf.WithHTTPClient(ts.Client()), csaf.WithDir(dir), csaf.WithRetry(0), csaf.WithConcurrency(2), csaf.WithWait(0))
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
