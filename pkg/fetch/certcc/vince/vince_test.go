package vince_test

import (
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/certcc/vince"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

// monthPath is the path of a monthly listing, under /vuls/api/.
var monthPath = regexp.MustCompile(`^\d{4}/\d{1,2}/$`)

// errorResponse is how the API answers a request it fails on, or one for a
// note it has not got.
const errorResponse = `{"error": "Content requested either does not exist or you do not have permissions to view it!"}`

func TestFetch(t *testing.T) {
	tests := []struct {
		name string
		// fixtures holds a file for each response the API makes, at its path
		// under /vuls/api/ with .json in place of the trailing slash.
		fixtures string
		golden   string
		// cut has the body of the first response fail partway.
		cut bool
		// odd is the path of a response under /vuls/api/ that is answered
		// with each of answers in turn before its fixture is served, or that
		// is redirected to the path redirect.
		odd      string
		answers  []string
		redirect string
		retry    int
		hasError bool
	}{
		{
			name:     "happy",
			fixtures: "happy",
			golden:   "happy",
		},
		{
			// The body cut off is asked for again, and the fetch comes out as
			// if it had not been.
			name:     "body cut off partway",
			fixtures: "happy",
			golden:   "happy",
			cut:      true,
			retry:    1,
		},
		{
			// The API answers a request it fails on with HTTP 200 and an error
			// object. The part is asked for again, and the fetch comes out as
			// if it had not failed.
			name:     "error response, then the part",
			fixtures: "happy",
			golden:   "happy",
			odd:      "257161/vendors/vuls/",
			answers:  []string{errorResponse},
			retry:    1,
		},
		{
			// A body cut short that still arrives whole, as far as HTTP goes,
			// is asked for again too.
			name:     "a body that is not whole JSON, then the part",
			fixtures: "happy",
			golden:   "happy",
			odd:      "257161/vuls/",
			answers:  []string{`[{"note": "VU#257161"`},
			retry:    1,
		},
		{
			// An array after a space that JSON does not allow, one that
			// bytes.TrimSpace would take away, is asked for again too: the
			// continuation decodes the body as it came.
			name:     "a body with a space JSON does not allow, then the part",
			fixtures: "happy",
			golden:   "happy",
			odd:      "257161/vendors/",
			answers:  []string{"\u00a0[]"},
			retry:    1,
		},
		{
			// A note listed whose vendors are answered with an error object
			// every time.
			name:     "error response",
			fixtures: "error-response",
			hasError: true,
		},
		{
			// The vendors of a note redirected to its vendor statuses, which
			// would be taken for that part and leave the note without vendors.
			name:     "redirected part",
			fixtures: "happy",
			odd:      "257161/vendors/",
			redirect: "257161/vendors/vuls/",
			hasError: true,
		},
		{
			// A month redirected to one without notes, which would be taken
			// for it: the fetch would go on without VU#800113.
			name:     "redirected month",
			fixtures: "happy",
			odd:      "2008/7/",
			redirect: "2000/1/",
			hasError: true,
		},
		{
			// The vuls of a note answered with one of another note.
			name:     "vul of another note",
			fixtures: "happy",
			odd:      "257161/vuls/",
			answers:  []string{`[{"note": "800113", "uid": "VU#800113.1"}]`},
			hasError: true,
		},
		{
			// The vendors of a note answered with one of another note.
			name:     "vendor of another note",
			fixtures: "happy",
			odd:      "257161/vendors/",
			answers:  []string{`[{"note": "800113", "vendor": "Example"}]`},
			hasError: true,
		},
		{
			// The vendor records of a note from before VINCE answered with one
			// of another note.
			name:     "vendor record of another note",
			fixtures: "happy",
			odd:      "800113/vendors/",
			answers:  []string{`[{"vuid": "VU#257161", "idnumber": "257161", "vendor": "Example"}]`},
			hasError: true,
		},
		{
			// A month answered with null, which would decode as a month
			// without notes: the fetch would go on without VU#800113.
			name:     "null response",
			fixtures: "happy",
			odd:      "2008/7/",
			answers:  []string{"null"},
			hasError: true,
		},
		{
			name:     "unexpected idnumber",
			fixtures: "unexpected-idnumber",
			hasError: true,
		},
		{
			name:     "unexpected vuid",
			fixtures: "unexpected-vuid",
			hasError: true,
		},
		{
			name:     "duplicate note",
			fixtures: "duplicate",
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu       sync.Mutex
				answered int
			)
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p, ok := strings.CutPrefix(r.URL.Path, "/vuls/api/")
				if !ok {
					http.NotFound(w, r)
					return
				}

				if p == tt.odd && tt.redirect != "" {
					http.Redirect(w, r, "/vuls/api/"+tt.redirect, http.StatusFound)
					return
				}
				if p == tt.odd {
					mu.Lock()
					i := answered
					answered++
					mu.Unlock()
					if i < len(tt.answers) {
						_, _ = w.Write([]byte(tt.answers[i]))
						return
					}
				}

				name := filepath.Join("testdata", "fixtures", tt.fixtures, filepath.FromSlash(strings.TrimSuffix(p, "/"))+".json")
				switch _, err := os.Stat(name); {
				case err == nil:
					http.ServeFile(w, r, name)
				case errors.Is(err, fs.ErrNotExist) && monthPath.MatchString(p):
					// A month without notes, as the API answers it.
					_, _ = w.Write([]byte("[]"))
				case errors.Is(err, fs.ErrNotExist):
					// Anything else the API has not got, as it answers it.
					_, _ = w.Write([]byte(errorResponse))
				default:
					http.Error(w, err.Error(), http.StatusInternalServerError)
				}
			}))

			hc := ts.Client()
			var cut *utiltest.CutBody
			if tt.cut {
				cut = &utiltest.CutBody{Next: hc.Transport, After: 1, Err: errors.New("stream error: stream ID 1; INTERNAL_ERROR; received from peer")}
				hc = &http.Client{Transport: cut}
			}

			dir := t.TempDir()
			err := vince.Fetch(vince.WithHTTPClient(hc), vince.WithDir(dir), vince.WithRetry(tt.retry), vince.WithConcurrency(2), vince.WithWait(0))
			if cut != nil && !cut.Cut() {
				t.Error("no response was cut off")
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
				if err := utiltest.Diff(filepath.Join("testdata", "golden", tt.golden), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}
