package http_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/pkg/errors"

	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

func TestNewClient_WithClientHTTPClient(t *testing.T) {
	supplied := &http.Client{}

	tests := []struct {
		name   string
		client *http.Client
	}{
		{
			// production fetchers forward their test-only httpClient field,
			// which is nil outside tests, so the pooled default has to stay
			name:   "nil keeps the default",
			client: nil,
		},
		{
			name:   "supplied client is used",
			client: supplied,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := utilhttp.NewClient(utilhttp.WithClientHTTPClient(tt.client)).HTTPClient
			switch {
			case tt.client == nil && got == nil:
				t.Error("HTTPClient is nil, want the pooled default")
			case tt.client != nil && got != tt.client:
				t.Errorf("HTTPClient = %p, want the supplied client %p", got, tt.client)
			}
		})
	}
}

func TestNewClient_WithClientUserAgent(t *testing.T) {
	tests := []struct {
		name string
		// header is the header the request is made with.
		header http.Header
		// status is the status of the first response, 200 if it is 0. The
		// request after it is answered with 200.
		status int
		// want is the User-Agent of each request the server got, "" for
		// none.
		want []string
	}{
		{
			name: "set",
			want: []string{"vuls-data-update/v0.0.0-20261126020019-9f06544f77cb (+https://github.com/MaineK00n/vuls-data-update)"},
		},
		{
			name:   "set on a retry",
			status: http.StatusServiceUnavailable,
			want: []string{
				"vuls-data-update/v0.0.0-20261126020019-9f06544f77cb (+https://github.com/MaineK00n/vuls-data-update)",
				"vuls-data-update/v0.0.0-20261126020019-9f06544f77cb (+https://github.com/MaineK00n/vuls-data-update)",
			},
		},
		{
			name:   "set on a redirect",
			status: http.StatusFound,
			want: []string{
				"vuls-data-update/v0.0.0-20261126020019-9f06544f77cb (+https://github.com/MaineK00n/vuls-data-update)",
				"vuls-data-update/v0.0.0-20261126020019-9f06544f77cb (+https://github.com/MaineK00n/vuls-data-update)",
			},
		},
		{
			name:   "the request's own kept",
			header: http.Header{"User-Agent": []string{"curl/8.17.0"}},
			want:   []string{"curl/8.17.0"},
		},
		{
			// http.Transport sends none for an empty one.
			name:   "the request's empty one kept",
			header: http.Header{"User-Agent": []string{""}},
			want:   []string{""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				mu  sync.Mutex
				got []string
			)
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				got = append(got, r.Header.Get("User-Agent"))
				n := len(got)
				mu.Unlock()

				if n == 1 && tt.status != 0 {
					if tt.status == http.StatusFound {
						w.Header().Set("Location", "/moved")
					}
					w.WriteHeader(tt.status)
					return
				}
				_, _ = io.WriteString(w, "whole")
			}))

			hc := ts.Client()
			transport := hc.Transport
			// The User-Agent is given first, to show that the client given
			// after it still gets it.
			client := utilhttp.NewClient(utilhttp.WithClientUserAgent("vuls-data-update/v0.0.0-20261126020019-9f06544f77cb (+https://github.com/MaineK00n/vuls-data-update)"), utilhttp.WithClientHTTPClient(hc), utilhttp.WithClientRetryMax(1), utilhttp.WithClientRetryWaitMin(time.Millisecond), utilhttp.WithClientRetryWaitMax(time.Millisecond))
			if hc.Transport != transport {
				t.Error("NewClient() changed the Transport of the client passed in")
			}

			resp, err := client.Get("https://example.com/sightings", utilhttp.WithRequestHeader(tt.header))
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusOK)
			}

			mu.Lock()
			defer mu.Unlock()
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("User-Agent (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestNewClient_WithClientUserAgent_CloseIdleConnections(t *testing.T) {
	inner := &closeIdleCounter{RoundTripper: http.DefaultTransport}
	client := utilhttp.NewClient(utilhttp.WithClientHTTPClient(&http.Client{Transport: inner}), utilhttp.WithClientUserAgent("vuls-data-update/devel (+https://github.com/MaineK00n/vuls-data-update)"))
	client.HTTPClient.CloseIdleConnections()
	if inner.calls != 1 {
		t.Errorf("CloseIdleConnections calls on the inner transport = %d, want 1", inner.calls)
	}
}

func TestClient_PipelineGet(t *testing.T) {
	tests := []struct {
		name        string
		urls        int
		concurrency int
		hasError    bool
	}{
		{
			name:        "happy",
			urls:        3,
			concurrency: 1,
		},
		{
			// errgroup would block on the first request rather than
			// return, so this has to be rejected up front
			name:        "zero concurrency",
			urls:        1,
			concurrency: 0,
			hasError:    true,
		},
		{
			name:        "zero concurrency, nothing to fetch",
			urls:        0,
			concurrency: 0,
			hasError:    true,
		},
		{
			// errgroup reads a negative limit as no limit at all, which
			// is a shape callers may rely on and not what is broken here
			name:        "negative concurrency",
			urls:        3,
			concurrency: -1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The in-memory network sends every request to the test server,
			// whatever its host.
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))

			urls := make([]string, 0, tt.urls)
			for range tt.urls {
				urls = append(urls, "https://example.com/")
			}

			done := make(chan error, 1)
			go func() {
				done <- utilhttp.NewClient(utilhttp.WithClientHTTPClient(ts.Client())).PipelineGet(urls, tt.concurrency, 0, true, func(resp *http.Response) error {
					defer resp.Body.Close()
					return nil
				})
			}()

			select {
			case err := <-done:
				switch {
				case err != nil && !tt.hasError:
					t.Error("unexpected error:", err)
				case err == nil && tt.hasError:
					t.Error("expected error has not occurred")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("PipelineGet() did not return")
			}
		})
	}
}

func TestClient_PipelineGet_error(t *testing.T) {
	tests := []struct {
		name    string
		url     string
		status  int
		wantErr string
	}{
		{
			// The URL is what a failed request is traced by. Nothing of the
			// response is part of the message: not its headers, which carry
			// a cookie here, and not its pointers.
			name:    "continuation",
			url:     "https://example.com/2026/advisory.json",
			status:  http.StatusNotFound,
			wantErr: "1 of 1 requests failed: continuation, url: https://example.com/2026/advisory.json: error response with status code 404",
		},
		{
			name:    "continuation, password in the URL",
			url:     "https://user:password@example.com/2026/advisory.json",
			status:  http.StatusNotFound,
			wantErr: "1 of 1 requests failed: continuation, url: https://user:xxxxx@example.com/2026/advisory.json: error response with status code 404",
		},
		{
			// The request itself failed, so the continuation is never called,
			// and it is Do that names the URL.
			name:    "do, password in the URL",
			url:     "https://user:password@example.com/2026/advisory.json",
			status:  http.StatusInternalServerError,
			wantErr: "1 of 1 requests failed: do: http request, url: https://user:xxxxx@example.com/2026/advisory.json: ",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				http.SetCookie(w, &http.Cookie{Name: "session", Value: "secret"})
				w.WriteHeader(tt.status)
			}))

			err := utilhttp.NewClient(utilhttp.WithClientHTTPClient(ts.Client()), utilhttp.WithClientRetryMax(0)).PipelineGet([]string{tt.url}, 1, 0, true, func(resp *http.Response) error {
				defer resp.Body.Close()
				return errors.Errorf("error response with status code %d", resp.StatusCode)
			})
			if err == nil || !strings.HasPrefix(err.Error(), tt.wantErr) {
				t.Errorf("PipelineGet() error = %v, want it to start with %q", err, tt.wantErr)
			}
			// Neither the password nor the cookie reaches any part of the message.
			for _, s := range []string{"password", "secret"} {
				if err != nil && strings.Contains(err.Error(), s) {
					t.Errorf("PipelineGet() error = %v, want it not to contain %q", err, s)
				}
			}
		})
	}
}

func TestClient_PipelineGet_errors(t *testing.T) {
	urls := func(n int) []string {
		us := make([]string, 0, n)
		for i := range n {
			us = append(us, fmt.Sprintf("https://example.com/%d.json", i))
		}
		return us
	}
	named := regexp.MustCompile(`continuation, url: (\S+): `)

	tests := []struct {
		name string
		urls []string
		// fail lists the URLs answered with a 404, in request order.
		fail        []string
		concurrency int
		// laterSooner answers request i of n after (n-i)*10 ms, so that the
		// later requests finish first.
		laterSooner bool
		wantPrefix  string
	}{
		{
			// A failed request does not stop the others, so the error names
			// every one that failed, and none that did not. One at a time,
			// the request after the first failure is made only if a failure
			// stops nothing.
			name:        "every failure is named",
			urls:        urls(3),
			fail:        []string{"https://example.com/0.json", "https://example.com/2.json"},
			concurrency: 1,
			wantPrefix:  "2 of 3 requests failed: ",
		},
		{
			// However many fail, as when a source is down for the whole
			// run, each of them is named.
			name:        "every failure is named, however many",
			urls:        urls(25),
			fail:        urls(25),
			concurrency: 4,
			wantPrefix:  "25 of 25 requests failed: ",
		},
		{
			// The failures are named in the order of the requests, not in
			// the order they finish in.
			name:        "failures are named in request order",
			urls:        urls(8),
			fail:        urls(8),
			concurrency: 8,
			laterSooner: true,
			wantPrefix:  "8 of 8 requests failed: ",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.laterSooner {
					i, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), ".json"))
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					time.Sleep(time.Duration(len(tt.urls)-i) * 10 * time.Millisecond)
				}
				if slices.Contains(tt.fail, fmt.Sprintf("https://example.com%s", r.URL.Path)) {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))

			err := utilhttp.NewClient(utilhttp.WithClientHTTPClient(ts.Client()), utilhttp.WithClientRetryMax(0)).PipelineGet(tt.urls, tt.concurrency, 0, true, func(resp *http.Response) error {
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					return errors.Errorf("error response with status code %d", resp.StatusCode)
				}
				return nil
			})
			if err == nil || !strings.HasPrefix(err.Error(), tt.wantPrefix) {
				t.Fatalf("PipelineGet() error = %v, want it to start with %q", err, tt.wantPrefix)
			}
			got := make([]string, 0, len(tt.fail))
			for _, m := range named.FindAllStringSubmatch(err.Error(), -1) {
				got = append(got, m[1])
			}
			if diff := cmp.Diff(tt.fail, got); diff != "" {
				t.Errorf("PipelineGet() error names other requests than failed, or in another order (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestOriginalURL(t *testing.T) {
	tests := []struct {
		name  string
		url   string
		final string
		want  string
	}{
		{
			name:  "no redirect",
			url:   "https://example.com/c",
			final: "https://example.com/c",
			want:  "https://example.com/c",
		},
		{
			name:  "one redirect",
			url:   "https://example.com/b",
			final: "https://example.com/c",
			want:  "https://example.com/b",
		},
		{
			// walking back a single step would stop at /b
			name:  "two redirects",
			url:   "https://example.com/a",
			final: "https://example.com/c",
			want:  "https://example.com/a",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// /a redirects to /b, and /b to /c, which answers.
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/a":
					http.Redirect(w, r, "/b", http.StatusFound)
				case "/b":
					http.Redirect(w, r, "/c", http.StatusFound)
				default:
					w.WriteHeader(http.StatusOK)
				}
			}))

			var final, got string
			if err := utilhttp.NewClient(utilhttp.WithClientHTTPClient(ts.Client()), utilhttp.WithClientRetryMax(0)).PipelineGet([]string{tt.url}, 1, 0, true, func(resp *http.Response) error {
				defer resp.Body.Close()
				final, got = resp.Request.URL.String(), utilhttp.OriginalURL(resp).String()
				return nil
			}); err != nil {
				t.Fatal("unexpected error:", err)
			}
			// resp.Request is the last request of the chain, so this shows
			// the redirects were followed.
			if final != tt.final {
				t.Fatalf("resp.Request.URL = %s, want %s", final, tt.final)
			}
			if got != tt.want {
				t.Errorf("OriginalURL() = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestBufferBody(t *testing.T) {
	tests := []struct {
		name   string
		buffer bool
		// body is the response, sent whole or cut off halfway.
		body string
		// cut is how many responses are cut off partway through the body
		// before one is sent whole, with status, or 200 if it is 0.
		cut    int
		status int
		// wantStatus is the status of the response Get returns, or 0 if it
		// returns none.
		wantStatus   int
		want         string
		wantRequests int
		hasError     bool
	}{
		{
			// The body is read within the retry loop, so a cut one is asked
			// for again, for as many retries as the client has.
			name:         "buffered",
			body:         `{"updates":[{"alias":"FEDORA-2026-c3ea7d7b0e"}]}`,
			buffer:       true,
			cut:          2,
			wantStatus:   http.StatusOK,
			want:         `{"updates":[{"alias":"FEDORA-2026-c3ea7d7b0e"}]}`,
			wantRequests: 3,
		},
		{
			name:         "buffered, retries run out",
			body:         `{"updates":[{"alias":"FEDORA-2026-c3ea7d7b0e"}]}`,
			buffer:       true,
			cut:          3,
			wantStatus:   0,
			wantRequests: 3,
			hasError:     true,
		},
		{
			// A response that did not succeed is handed on as it is, for the
			// retry policy to judge by its status, cut body or not: a 403 is
			// not retried, and Get returns it, whose body then fails to read.
			name:         "buffered, a 403 cut off",
			buffer:       true,
			body:         `{"error":"forbidden"}`,
			cut:          1,
			status:       http.StatusForbidden,
			wantStatus:   http.StatusForbidden,
			wantRequests: 1,
			hasError:     true,
		},
		{
			// Without it, the response is returned once its header is in, and
			// the cut fails whatever reads the body, with no retry.
			name:         "not buffered",
			body:         `{"updates":[{"alias":"FEDORA-2026-c3ea7d7b0e"}]}`,
			cut:          1,
			wantStatus:   http.StatusOK,
			wantRequests: 1,
			hasError:     true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requests atomic.Int64
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", strconv.Itoa(len(tt.body)))
				if requests.Add(1) > int64(tt.cut) {
					_, _ = io.WriteString(w, tt.body)
					return
				}
				// Half of the body, and then the connection is gone.
				if tt.status != 0 {
					w.WriteHeader(tt.status)
				}
				_, _ = io.WriteString(w, tt.body[:len(tt.body)/2])
				_ = http.NewResponseController(w).Flush()
				panic(http.ErrAbortHandler)
			}))

			hc := ts.Client()
			transport := hc.Transport
			if tt.buffer {
				hc = utilhttp.BufferBody(hc)
				if ts.Client().Transport != transport {
					t.Error("BufferBody() changed the Transport of the client passed in")
				}
			}
			client := utilhttp.NewClient(utilhttp.WithClientHTTPClient(hc), utilhttp.WithClientRetryMax(2), utilhttp.WithClientRetryWaitMin(time.Millisecond), utilhttp.WithClientRetryWaitMax(time.Millisecond))

			var status int
			got, err := func() (string, error) {
				resp, err := client.Get("https://example.com/updates")
				if err != nil {
					return "", err
				}
				defer resp.Body.Close()
				status = resp.StatusCode
				bs, err := io.ReadAll(resp.Body)
				return string(bs), err
			}()
			if status != tt.wantStatus {
				t.Errorf("status = %d, want %d", status, tt.wantStatus)
			}
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err == nil && got != tt.want:
				t.Errorf("body = %q, want %q", got, tt.want)
			}
			if n := requests.Load(); n != int64(tt.wantRequests) {
				t.Errorf("requests = %d, want %d", n, tt.wantRequests)
			}
		})
	}
}

// closeIdleCounter is a transport that counts the calls to its
// CloseIdleConnections.
type closeIdleCounter struct {
	http.RoundTripper
	calls int
}

func (c *closeIdleCounter) CloseIdleConnections() {
	c.calls++
}

func TestBufferBody_CloseIdleConnections(t *testing.T) {
	// The client closes idle connections when it gives up on a request, and
	// http.Client passes the call only to a transport that has the method.
	inner := &closeIdleCounter{RoundTripper: http.DefaultTransport}
	client := utilhttp.NewClient(utilhttp.WithClientHTTPClient(utilhttp.BufferBody(&http.Client{Transport: inner})))
	client.HTTPClient.CloseIdleConnections()
	if inner.calls != 1 {
		t.Errorf("CloseIdleConnections calls on the inner transport = %d, want 1", inner.calls)
	}
}

func TestBufferBody_nil(t *testing.T) {
	// A nil client stands for the pooled default, which reaches the server
	// only on loopback, not on the in-memory network of ts.Client().
	ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "whole")
	}))
	ts.Start()

	hc := utilhttp.BufferBody(nil)
	if hc == nil {
		t.Fatal("BufferBody(nil) = nil")
	}
	resp, err := hc.Get(ts.URL)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	defer resp.Body.Close()
	bs, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal("unexpected error:", err)
	}
	if string(bs) != "whole" {
		t.Errorf("body = %q, want %q", bs, "whole")
	}
}

// roundTripperFunc answers every request with what it returns.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestBufferBody_noBody(t *testing.T) {
	tests := []struct {
		name  string
		spool bool
		// status and body are the response the inner transport returns.
		status int
		body   io.ReadCloser
	}{
		{
			// A body known to be empty is handed on as it is, rather than read
			// ahead into an empty one.
			name:   "buffered, a 204 with http.NoBody",
			status: http.StatusNoContent,
			body:   http.NoBody,
		},
		{
			// A nil body comes only from a transport other than
			// http.Transport, and http.Client replaces it with an empty one.
			name:   "buffered, a 200 with a nil body",
			status: http.StatusOK,
			body:   nil,
		},
		{
			// Spooling it would need a temporary file, and the temporary
			// directory is missing.
			name:   "spooled, a 204 with http.NoBody",
			spool:  true,
			status: http.StatusNoContent,
			body:   http.NoBody,
		},
		{
			name:   "spooled, a 200 with a nil body",
			spool:  true,
			status: http.StatusOK,
			body:   nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// os.TempDir reads TMPDIR on Unix and TMP on Windows.
			missing := filepath.Join(t.TempDir(), "missing")
			t.Setenv("TMPDIR", missing)
			t.Setenv("TMP", missing)

			inner := &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: tt.status, Header: make(http.Header), Body: tt.body, Request: req}, nil
			})}
			hc := utilhttp.BufferBody(inner)
			if tt.spool {
				hc = utilhttp.SpoolBody(inner)
			}

			resp, err := hc.Get("https://example.com/feed.json.gz")
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tt.status {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.status)
			}
			// The client sets no timeout, so http.Client leaves the body it
			// is given as it is.
			if tt.body == http.NoBody && resp.Body != http.NoBody {
				t.Errorf("body = %T, want http.NoBody, handed on as it is", resp.Body)
			}
			bs, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			if len(bs) != 0 {
				t.Errorf("body = %q, want it empty", bs)
			}
		})
	}
}

func TestSpoolBody(t *testing.T) {
	tests := []struct {
		name string
		// body is the response, sent whole or cut off halfway.
		body string
		// cut is how many responses are cut off partway through the body
		// before one is sent whole, with status, or 200 if it is 0, and
		// retryAfter as their Retry-After if it is set.
		cut        int
		status     int
		retryAfter string
		want       string
		// wantBackoff is what the backoff is given before each retry: the
		// status and Retry-After of the response, or "no response".
		wantBackoff  []string
		wantRequests int
		hasError     bool
	}{
		{
			// The body is written to a file within the retry loop, so a cut
			// one is asked for again, as with BufferBody.
			name:         "spooled",
			body:         `{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}`,
			cut:          2,
			want:         `{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}`,
			wantBackoff:  []string{"no response", "no response"},
			wantRequests: 3,
		},
		{
			name:         "spooled, retries run out",
			body:         `{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}`,
			cut:          3,
			wantBackoff:  []string{"no response", "no response"},
			wantRequests: 3,
			hasError:     true,
		},
		{
			// A 503 is handed on unspooled, its body cut off or not, so the
			// retry policy and the backoff judge it by its status and its
			// Retry-After.
			name:         "503 cut off, then whole",
			body:         `{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}`,
			cut:          2,
			status:       http.StatusServiceUnavailable,
			retryAfter:   "1",
			want:         `{"vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}`,
			wantBackoff:  []string{"503, Retry-After: 1", "503, Retry-After: 1"},
			wantRequests: 3,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The files go to os.TempDir, which is watched for what is left.
			// It reads TMPDIR on Unix and TMP on Windows.
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			t.Setenv("TMP", tmp)
			files := func() int {
				es, err := os.ReadDir(tmp)
				if err != nil {
					t.Fatal("unexpected error:", err)
				}
				return len(es)
			}

			var requests atomic.Int64
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if requests.Add(1) > int64(tt.cut) {
					w.Header().Set("Content-Length", strconv.Itoa(len(tt.body)))
					_, _ = io.WriteString(w, tt.body)
					return
				}
				// Half of the body, and then the connection is gone.
				w.Header().Set("Content-Length", strconv.Itoa(len(tt.body)))
				if tt.retryAfter != "" {
					w.Header().Set("Retry-After", tt.retryAfter)
				}
				if tt.status != 0 {
					w.WriteHeader(tt.status)
				}
				_, _ = io.WriteString(w, tt.body[:len(tt.body)/2])
				_ = http.NewResponseController(w).Flush()
				panic(http.ErrAbortHandler)
			}))

			var backoff []string
			client := utilhttp.NewClient(utilhttp.WithClientHTTPClient(utilhttp.SpoolBody(ts.Client())), utilhttp.WithClientRetryMax(2), utilhttp.WithClientBackoff(func(_, _ time.Duration, _ int, resp *http.Response) time.Duration {
				if resp == nil {
					backoff = append(backoff, "no response")
				} else {
					backoff = append(backoff, fmt.Sprintf("%d, Retry-After: %s", resp.StatusCode, resp.Header.Get("Retry-After")))
				}
				return time.Millisecond
			}))

			got, err := func() (string, error) {
				resp, err := client.Get("https://example.com/feed.json.gz")
				if err != nil {
					return "", err
				}
				defer resp.Body.Close()
				// The cut bodies' files are gone, and the whole one's is
				// there until the body is closed.
				if n := files(); n != 1 {
					t.Errorf("files while the body is open = %d, want 1", n)
				}
				bs, err := io.ReadAll(resp.Body)
				return string(bs), err
			}()
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err == nil && got != tt.want:
				t.Errorf("body = %q, want %q", got, tt.want)
			}
			if n := requests.Load(); n != int64(tt.wantRequests) {
				t.Errorf("requests = %d, want %d", n, tt.wantRequests)
			}
			if diff := cmp.Diff(tt.wantBackoff, backoff); diff != "" {
				t.Errorf("backoff given (-expected +got):\n%s", diff)
			}
			if n := files(); n != 0 {
				t.Errorf("files left = %d, want 0", n)
			}
		})
	}
}
