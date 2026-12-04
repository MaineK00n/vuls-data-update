package cve_test

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/cve"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestFetch(t *testing.T) {
	type answer struct {
		// status is 200 if it is 0.
		status int
		header map[string]string
		body   string
		// cut sends half of body, short of its Content-Length, and then drops
		// the connection.
		cut bool
	}
	tests := []struct {
		name string
		// odd names a CVE file whose first requests get answers, one each,
		// before the file itself is served, and wantAsked is how many times
		// that file is asked for.
		odd       string
		answers   []answer
		wantAsked int
		retry     int
		hasError  bool
		// wantErr, if set, is a part of the error's message.
		wantErr string
		// wantLogs are parts of what is logged.
		wantLogs []string
	}{
		{
			name: "happy",
		},
		{
			// Red Hat now and then answers a CVE it lists with a JSON string
			// for a while. The CVE is asked for again, and the fetch comes
			// out as if it had not been.
			name: "a CVE answered with a JSON string, then itself",
			odd:  "CVE-2023-6204.json",
			answers: []answer{
				{
					header: map[string]string{
						"Content-Type":           "application/json",
						"Date":                   "Thu, 03 Dec 2026 09:12:34 GMT",
						"X-Rh-Edge-Cache-Status": "Miss from child, Hit from parent",
						"X-Rh-Edge-Request-Id":   "62f44574",
					},
					body: `"a string, not a CVE"`,
				},
			},
			wantAsked: 2,
			retry:     1,
			// What was answered, and where it came from, is on record although
			// asking again got the CVE.
			wantLogs: []string{
				`level=WARN msg="Red Hat answered a CVE with a body that is not a JSON object" url=https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2023-6204.json cache_status="Miss from child, Hit from parent" date="Thu, 03 Dec 2026 09:12:34 GMT" content_type=application/json request_id=62f44574 length=21 body="\"a string, not a CVE\""`,
			},
		},
		{
			// When the retries run out, the error quotes what was answered.
			name: "a CVE answered with a JSON string every time",
			odd:  "CVE-2023-6204.json",
			answers: []answer{
				{header: map[string]string{"Content-Type": "application/json"}, body: `"a string, not a CVE"`},
				{header: map[string]string{"Content-Type": "application/json"}, body: `"a string, not a CVE"`},
			},
			wantAsked: 2,
			retry:     1,
			hasError:  true,
			wantErr:   `unexpected response body. expected: "a JSON object", actual: "\"a string, not a CVE\"" (the first 21 of 21 bytes)`,
		},
		{
			// A 200 whose body is cut off partway is asked for again too.
			name: "a CVE cut off partway, then itself",
			odd:  "CVE-2023-6204.json",
			answers: []answer{
				{header: map[string]string{"Content-Type": "application/json"}, body: `{"name":"CVE-2023-6204","threat_severity":"Moderate"}`, cut: true},
			},
			wantAsked: 2,
			retry:     1,
		},
		{
			// A 403 is left to the continuation, cut off or not: it is not
			// retried, and the fetch fails on its status.
			name: "a CVE answered with a 403 cut off partway",
			odd:  "CVE-2023-6204.json",
			answers: []answer{
				{status: http.StatusForbidden, header: map[string]string{"Content-Type": "application/json"}, body: `{"message":"Forbidden"}`, cut: true},
			},
			wantAsked: 1,
			retry:     1,
			hasError:  true,
			wantErr:   "continuation, url: https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2023-6204.json: error response with status code 403",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var asked atomic.Int64
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if path.Base(r.URL.Path) == tt.odd {
					if n := int(asked.Add(1)); n <= len(tt.answers) {
						a := tt.answers[n-1]
						for k, v := range a.header {
							w.Header().Set(k, v)
						}
						if !a.cut {
							if a.status != 0 {
								w.WriteHeader(a.status)
							}
							if _, err := io.WriteString(w, a.body); err != nil {
								t.Errorf("unexpected error: %v", err)
							}
							return
						}
						w.Header().Set("Content-Length", strconv.Itoa(len(a.body)))
						if a.status != 0 {
							w.WriteHeader(a.status)
						}
						if _, err := io.WriteString(w, a.body[:len(a.body)/2]); err != nil {
							t.Errorf("unexpected error: %v", err)
						}
						if err := http.NewResponseController(w).Flush(); err != nil {
							t.Errorf("unexpected error: %v", err)
						}
						panic(http.ErrAbortHandler)
					}
				}
				switch path.Base(r.URL.Path) {
				case "cve.json":
					f, err := os.Open(filepath.Join("testdata", "fixtures", "cve.json"))
					if err != nil {
						http.NotFound(w, r)
					}
					defer f.Close()

					var entries []any
					if err := json.UnmarshalRead(f, &entries); err != nil {
						http.Error(w, "Internal Server Error", http.StatusInternalServerError)
					}

					before, err := time.Parse("2006-01-02", r.URL.Query().Get("before"))
					if err != nil {
						http.Error(w, "Bad Request", http.StatusBadRequest)
					}
					after, err := time.Parse("2006-01-02", r.URL.Query().Get("after"))
					if err != nil {
						http.Error(w, "Bad Request", http.StatusBadRequest)
					}

					var filtered []any
					for _, e := range entries {
						t, err := time.Parse("2006-01-02T00:00:00Z", e.(map[string]any)["public_date"].(string))
						if err != nil {
							http.Error(w, "Internal Server Error", http.StatusInternalServerError)
						}
						if (t.Equal(after) || t.After(after)) && (t.Equal(before) || t.Before(before)) {
							filtered = append(filtered, e)
						}
					}

					page, err := strconv.Atoi(r.URL.Query().Get("page"))
					if err != nil || page < 0 {
						http.Error(w, "Bad Request", http.StatusBadRequest)
					}

					per_page, err := strconv.Atoi(r.URL.Query().Get("per_page"))
					if err != nil || page < 0 {
						http.Error(w, "Bad Request", http.StatusBadRequest)
					}

					start := (page - 1) * per_page
					end := start + per_page
					if start > len(filtered) {
						start, end = 0, 0
					} else if end > len(filtered) {
						end = len(filtered)
					}

					bs, err := json.Marshal(filtered[start:end])
					if err != nil {
						http.Error(w, "Internal Server Error", http.StatusInternalServerError)
					}

					http.ServeContent(w, r, "cve.json", time.Now(), bytes.NewReader(bs))
				default:
					http.ServeFile(w, r, filepath.Join("testdata", "fixtures", path.Base(r.URL.Path)))
				}
			}))

			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			dir := t.TempDir()
			err := cve.Fetch(cve.WithHTTPClient(ts.Client()), cve.WithPerPage(2), cve.WithDir(dir), cve.WithRetry(tt.retry), cve.WithConcurrency(1), cve.WithWait(0))
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("Fetch() error = %v, want it to contain %q", err, tt.wantErr)
			}
			if n := asked.Load(); tt.odd != "" && n != int64(tt.wantAsked) {
				t.Errorf("%s was asked for %d times, want %d", tt.odd, n, tt.wantAsked)
			}
			for _, want := range tt.wantLogs {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("logs do not contain %q:\n%s", want, logs.String())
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
				if err := utiltest.Diff(filepath.Join("testdata", "golden"), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}
