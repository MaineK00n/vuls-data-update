package oras_test

import (
	"bytes"
	"crypto/rand"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"

	utilORAS "github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/util/oras"
)

// TestNewHTTPClient answers a request with the given statuses, one per
// request and the last one for every request after, and checks how many times
// the client sends it and what it gives back.
func TestNewHTTPClient(t *testing.T) {
	tests := []struct {
		name string
		// opts are given after WithRetryWait, which shortens the waits.
		opts         []utilORAS.Option
		statuses     []int
		wantRequests int
		wantStatus   int
	}{
		{
			name:         "unavailable twice",
			statuses:     []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusOK},
			wantRequests: 3,
			wantStatus:   http.StatusOK,
		},
		{
			name:         "unavailable every time",
			statuses:     []int{http.StatusServiceUnavailable},
			wantRequests: 5,
			wantStatus:   http.StatusServiceUnavailable,
		},
		{
			name:         "unavailable every time, 2 retries",
			opts:         []utilORAS.Option{utilORAS.WithRetry(2)},
			statuses:     []int{http.StatusServiceUnavailable},
			wantRequests: 3,
			wantStatus:   http.StatusServiceUnavailable,
		},
		{
			name:         "unavailable every time, no retry",
			opts:         []utilORAS.Option{utilORAS.WithRetry(0)},
			statuses:     []int{http.StatusServiceUnavailable},
			wantRequests: 1,
			wantStatus:   http.StatusServiceUnavailable,
		},
		{
			name:         "unavailable every time, a negative number of retries",
			opts:         []utilORAS.Option{utilORAS.WithRetry(-1)},
			statuses:     []int{http.StatusServiceUnavailable},
			wantRequests: 1,
			wantStatus:   http.StatusServiceUnavailable,
		},
		{
			name:         "unavailable twice, a negative wait",
			opts:         []utilORAS.Option{utilORAS.WithRetryWait(-time.Second)},
			statuses:     []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusOK},
			wantRequests: 3,
			wantStatus:   http.StatusOK,
		},
		{
			name:         "bad gateway once",
			statuses:     []int{http.StatusBadGateway, http.StatusOK},
			wantRequests: 2,
			wantStatus:   http.StatusOK,
		},
		{
			name:         "too many requests once",
			statuses:     []int{http.StatusTooManyRequests, http.StatusOK},
			wantRequests: 2,
			wantStatus:   http.StatusOK,
		},
		{
			name:         "not found, which a retry does not change",
			statuses:     []int{http.StatusNotFound, http.StatusOK},
			wantRequests: 1,
			wantStatus:   http.StatusNotFound,
		},
		{
			name:         "unauthorized, which a retry does not change",
			statuses:     []int{http.StatusUnauthorized, http.StatusOK},
			wantRequests: 1,
			wantStatus:   http.StatusUnauthorized,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.statuses[min(requests, len(tt.statuses)-1)])
				requests++
			}))

			originalTransport := http.DefaultTransport
			http.DefaultTransport = ts.Client().Transport
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			resp, err := utilORAS.NewHTTPClient(append([]utilORAS.Option{utilORAS.WithRetryWait(time.Millisecond)}, tt.opts...)...).Get("https://ghcr.io/v2/vulsio/vuls-data-db/manifests/vuls-data-raw-test")
			if err != nil {
				t.Fatalf("get: %v", err)
			}
			defer resp.Body.Close()

			if requests != tt.wantRequests {
				t.Errorf("requests = %d, want %d", requests, tt.wantRequests)
			}
			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
		})
	}
}

// TestNewHTTPClient_defaultPolicy asks the retry policy of a client made
// without options how long to wait before each retry of a 503, so that the
// waits of 75 seconds in all are checked without sleeping through them: 5
// seconds before the first retry, twice as long before each one after, give or
// take the jitter of a tenth and within 5 and 40 seconds, and no retry after
// the fourth. A 404 is not retried at all.
func TestNewHTTPClient_defaultPolicy(t *testing.T) {
	p, err := utilORAS.Policy(utilORAS.NewHTTPClient())
	if err != nil {
		t.Fatalf("policy: %v", err)
	}

	unavailable := &http.Response{StatusCode: http.StatusServiceUnavailable, Request: tokenRequest(t)}
	var total time.Duration
	for attempt := range 4 {
		wait, err := p.Retry(attempt, unavailable, nil)
		if err != nil {
			t.Fatalf("Retry(%d): %v", attempt, err)
		}
		base := 5 * time.Second << attempt
		lo, hi := max(base*9/10, 5*time.Second), min(base*11/10, 40*time.Second)
		if wait < lo || wait > hi {
			t.Errorf("Retry(%d) = %v, want between %v and %v", attempt, wait, lo, hi)
		}
		total += wait
	}
	if total < 68*time.Second || total > 79*time.Second {
		t.Errorf("total wait = %v, want about 75 seconds", total)
	}

	if wait, err := p.Retry(4, unavailable, nil); err != nil || wait >= 0 {
		t.Errorf("Retry(4) = %v, %v, want no retry", wait, err)
	}
	if wait, err := p.Retry(0, &http.Response{StatusCode: http.StatusNotFound}, nil); err != nil || wait >= 0 {
		t.Errorf("Retry(0) of a 404 = %v, %v, want no retry", wait, err)
	}
}

// TestNewHTTPClient_manyRetries asks the retry policy of a client with many
// retries how long to wait, as TestNewHTTPClient_defaultPolicy does. The cap
// of the waits, the wait before the last retry, overflows a Duration from 32
// retries of 5 seconds on: a cap that wrapped to a negative wait, as at 32 or
// 55, would retry nothing, and one that wrapped to zero, as from 56 on, would
// not wait at all.
func TestNewHTTPClient_manyRetries(t *testing.T) {
	unavailable := &http.Response{StatusCode: http.StatusServiceUnavailable, Request: tokenRequest(t)}
	for _, retries := range []int{31, 32, 33, 55, 56, 64, 1000} {
		t.Run(fmt.Sprintf("%d retries", retries), func(t *testing.T) {
			p, err := utilORAS.Policy(utilORAS.NewHTTPClient(utilORAS.WithRetry(retries)))
			if err != nil {
				t.Fatalf("policy: %v", err)
			}

			for _, attempt := range []int{0, 10} {
				wait, err := p.Retry(attempt, unavailable, nil)
				if err != nil {
					t.Fatalf("Retry(%d): %v", attempt, err)
				}
				base := 5 * time.Second << attempt
				if lo, hi := max(base*9/10, 5*time.Second), base*11/10; wait < lo || wait > hi {
					t.Errorf("Retry(%d) = %v, want between %v and %v", attempt, wait, lo, hi)
				}
			}
			if wait, err := p.Retry(retries-1, unavailable, nil); err != nil || wait < 5*time.Second {
				t.Errorf("Retry(%d) = %v, %v, want a retry after 5 seconds or more", retries-1, wait, err)
			}
			if wait, err := p.Retry(retries, unavailable, nil); err != nil || wait >= 0 {
				t.Errorf("Retry(%d) = %v, %v, want no retry", retries, wait, err)
			}
		})
	}
}

// TestNewHTTPClient_noWait asks the retry policy of a client with no wait how
// long to wait, for a 503 and for a 429 that says to wait 30 seconds: no wait
// is no wait whatever the server says and however many the retries, as the
// cap of the waits saturates only a wait that doubles.
func TestNewHTTPClient_noWait(t *testing.T) {
	unavailable := &http.Response{StatusCode: http.StatusServiceUnavailable, Request: tokenRequest(t)}
	tooMany := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"30"}}, Request: tokenRequest(t)}
	for _, retries := range []int{4, 63, 64, 1000} {
		t.Run(fmt.Sprintf("%d retries", retries), func(t *testing.T) {
			p, err := utilORAS.Policy(utilORAS.NewHTTPClient(utilORAS.WithRetryWait(0), utilORAS.WithRetry(retries)))
			if err != nil {
				t.Fatalf("policy: %v", err)
			}

			for _, resp := range []*http.Response{unavailable, tooMany} {
				if wait, err := p.Retry(0, resp, nil); err != nil || wait != 0 {
					t.Errorf("Retry(0) of a %d = %v, %v, want a retry at once", resp.StatusCode, wait, err)
				}
			}
		})
	}
}

// TestNewHTTPClient_log checks that a retry is logged with the URL of the
// request but not its query, which may carry a signature.
func TestNewHTTPClient_log(t *testing.T) {
	requests := 0
	ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		if requests == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))

	originalTransport := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() {
		http.DefaultTransport = originalTransport
	})

	var buf bytes.Buffer
	originalLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() {
		slog.SetDefault(originalLogger)
	})

	resp, err := utilORAS.NewHTTPClient(utilORAS.WithRetryWait(time.Millisecond)).Get("https://pkg-containers.githubusercontent.com/ghcr1/blobs/sha256:00?sig=secret")
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close()

	log := buf.String()
	for _, want := range []string{"level=WARN", "retry=1", "status=503", "url=https://pkg-containers.githubusercontent.com/ghcr1/blobs/sha256:00"} {
		if !strings.Contains(log, want) {
			t.Errorf("log %q does not contain %q", log, want)
		}
	}
	if strings.Contains(log, "secret") {
		t.Errorf("log %q contains the query", log)
	}
}

// TestNewHTTPClient_body sends a body to a registry that answers 503, as push
// and cp send the layer, and checks that one the client cannot rewind is sent
// once and not logged as retried, while one it can rewind is retried and
// logged.
func TestNewHTTPClient_body(t *testing.T) {
	tests := []struct {
		name string
		// body makes the body of the request. http.NewRequest gives a
		// GetBody, with which the client rewinds the body, to a
		// *strings.Reader, but not to one that is wrapped.
		body         func() io.Reader
		wantRequests int
		wantLogged   bool
	}{
		{
			name:         "a body that cannot be rewound",
			body:         func() io.Reader { return io.NopCloser(strings.NewReader("layer")) },
			wantRequests: 1,
		},
		{
			name:         "http.NoBody, which http.NewRequest gives no GetBody and oras takes for a body",
			body:         func() io.Reader { return http.NoBody },
			wantRequests: 1,
		},
		{
			name:         "an empty body that can be rewound",
			body:         func() io.Reader { return strings.NewReader("") },
			wantRequests: 3,
			wantLogged:   true,
		},
		{
			name:         "a body that can be rewound",
			body:         func() io.Reader { return strings.NewReader("layer") },
			wantRequests: 3,
			wantLogged:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests++
				if _, err := io.Copy(io.Discard, r.Body); err != nil {
					t.Errorf("read body: %v", err)
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			}))

			originalTransport := http.DefaultTransport
			http.DefaultTransport = ts.Client().Transport
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			var buf bytes.Buffer
			originalLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			t.Cleanup(func() {
				slog.SetDefault(originalLogger)
			})

			req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, "https://ghcr.io/v2/vulsio/vuls-data-db/blobs/uploads/00", tt.body())
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			resp, err := utilORAS.NewHTTPClient(utilORAS.WithRetryWait(time.Millisecond), utilORAS.WithRetry(2)).Do(req)
			if err != nil {
				t.Fatalf("put: %v", err)
			}
			defer resp.Body.Close()

			if requests != tt.wantRequests {
				t.Errorf("requests = %d, want %d", requests, tt.wantRequests)
			}
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusServiceUnavailable)
			}
			if logged := strings.Contains(buf.String(), "Retry a request to the registry"); logged != tt.wantLogged {
				t.Errorf("a retry logged = %t, want %t. log: %q", logged, tt.wantLogged, buf.String())
			}
		})
	}
}

// TestRetried fails every request with an error, as a transport that could not
// send it or got no answer does, and checks how many times the client sends
// it, whether it logs a retry, and whether Retried takes the error for one
// that the client retried and gave up on, also through what oras wraps it in.
// The same error is not one when it does not come from the client.
func TestRetried(t *testing.T) {
	tests := []struct {
		name string
		// err is what the transport under the client fails every request
		// with.
		err error
		// body makes the body of the request, if not nil.
		body func() io.Reader
		// getBodyErr has the body fail to be got again.
		getBodyErr bool
		// opts are given after WithRetryWait and WithRetry(2).
		opts         []utilORAS.Option
		wantRequests int
		// wantLogged is whether a retry is logged: when one is made, but for
		// a body that fails to be got again, which oras finds out only after
		// it has asked the policy.
		wantLogged bool
		want       bool
	}{
		{
			name:         "connection reset",
			err:          &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)},
			wantRequests: 3,
			wantLogged:   true,
			want:         true,
		},
		{
			name:         "unexpected EOF",
			err:          io.ErrUnexpectedEOF,
			wantRequests: 3,
			wantLogged:   true,
			want:         true,
		},
		{
			name:         "timeout",
			err:          os.ErrDeadlineExceeded,
			wantRequests: 3,
			wantLogged:   true,
			want:         true,
		},
		{
			name:         "EOF, which the client does not retry",
			err:          io.EOF,
			wantRequests: 1,
			want:         false,
		},
		{
			name:         "connection reset, with a body that cannot be rewound",
			err:          &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)},
			body:         func() io.Reader { return io.NopCloser(strings.NewReader("layer")) },
			wantRequests: 1,
			want:         false,
		},
		{
			name:         "connection reset, with a body that fails to be got again",
			err:          &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)},
			body:         func() io.Reader { return strings.NewReader("layer") },
			getBodyErr:   true,
			wantRequests: 1,
			wantLogged:   true,
			want:         false,
		},
		{
			name:         "connection reset, no retry",
			err:          &net.OpError{Op: "read", Net: "tcp", Err: os.NewSyscallError("read", syscall.ECONNRESET)},
			opts:         []utilORAS.Option{utilORAS.WithRetry(0)},
			wantRequests: 1,
			want:         false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requests := 0
			originalTransport := http.DefaultTransport
			http.DefaultTransport = roundTripperFunc(func(*http.Request) (*http.Response, error) {
				requests++
				return nil, tt.err
			})
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			var buf bytes.Buffer
			originalLogger := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
			t.Cleanup(func() {
				slog.SetDefault(originalLogger)
			})

			req, err := func() (*http.Request, error) {
				if tt.body != nil {
					return http.NewRequestWithContext(t.Context(), http.MethodPut, "https://ghcr.io/v2/vulsio/vuls-data-db/blobs/uploads/00", tt.body())
				}
				return http.NewRequestWithContext(t.Context(), http.MethodGet, "https://ghcr.io/v2/vulsio/vuls-data-db/blobs/sha256:00", nil)
			}()
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			if tt.getBodyErr {
				req.GetBody = func() (io.ReadCloser, error) {
					return nil, errors.New("get body")
				}
			}
			resp, err := utilORAS.NewHTTPClient(append([]utilORAS.Option{utilORAS.WithRetryWait(time.Millisecond), utilORAS.WithRetry(2)}, tt.opts...)...).Do(req)
			if err == nil {
				resp.Body.Close()
				t.Fatal("expected error has not occurred")
			}

			if requests != tt.wantRequests {
				t.Errorf("requests = %d, want %d", requests, tt.wantRequests)
			}
			if logged := strings.Contains(buf.String(), "Retry a request to the registry"); logged != tt.wantLogged {
				t.Errorf("a retry logged = %t, want %t. log: %q", logged, tt.wantLogged, buf.String())
			}
			if got := utilORAS.Retried(err); got != tt.want {
				t.Errorf("Retried() = %t, want %t. err: %v", got, tt.want, err)
			}
			// As oras wraps the error of a request for a token.
			if got := utilORAS.Retried(fmt.Errorf("GET %q: %w", "https://ghcr.io/token", err)); got != tt.want {
				t.Errorf("Retried() of the error wrapped = %t, want %t", got, tt.want)
			}
			if utilORAS.Retried(tt.err) {
				t.Errorf("Retried() takes %v, which the client did not return, for retried", tt.err)
			}
		})
	}

	if utilORAS.Retried(nil) {
		t.Error("Retried() takes no error for retried")
	}
}

// TestRetried_token fetches a blob through NewClient from a registry that asks
// for a token, as pull fetches the layer, and fails the request for the token.
// oras wraps that error, which hides a timeout from the predicate of oras, and
// an answer of the token service that is cut off fails with an unexpected EOF
// that the client has not retried: Retried has to tell both rightly.
func TestRetried_token(t *testing.T) {
	tests := []struct {
		name string
		// timeout fails the request for a token with a timeout, before any
		// answer. Otherwise the token service answers, but cuts its answer
		// off.
		timeout    bool
		wantTokens int
		want       bool
	}{
		{
			name:       "the request for a token times out",
			timeout:    true,
			wantTokens: 3,
			want:       true,
		},
		{
			name:       "the answer of the token service is cut off",
			wantTokens: 1,
			want:       false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tokens := 0
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/token" {
					w.Header().Set("WWW-Authenticate", `Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:vulsio/vuls-data-db:pull"`)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}

				tokens++
				w.Header().Set("Content-Type", "application/json")
				if _, err := fmt.Fprint(w, `{"token":"cut o`); err != nil {
					t.Errorf("write body: %v", err)
				}
			}))

			originalTransport := http.DefaultTransport
			http.DefaultTransport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if tt.timeout && r.URL.Path == "/token" {
					tokens++
					return nil, os.ErrDeadlineExceeded
				}
				return ts.Client().Transport.RoundTrip(r)
			})
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			repo, err := remote.NewRepository("ghcr.io/vulsio/vuls-data-db:test")
			if err != nil {
				t.Fatalf("new repository: %v", err)
			}
			repo.Client = utilORAS.NewClient(utilORAS.WithRetryWait(time.Millisecond), utilORAS.WithRetry(2))

			rc, err := repo.Fetch(t.Context(), ocispec.Descriptor{MediaType: "application/octet-stream", Digest: digest.FromString("layer"), Size: 5})
			if err == nil {
				rc.Close()
				t.Fatal("expected error has not occurred")
			}

			if tokens != tt.wantTokens {
				t.Errorf("requests for a token = %d, want %d", tokens, tt.wantTokens)
			}
			if !tt.timeout && !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Errorf("error = %v, want an unexpected EOF", err)
			}
			if got := utilORAS.Retried(err); got != tt.want {
				t.Errorf("Retried() = %t, want %t. err: %v", got, tt.want, err)
			}
		})
	}
}

// tokenRequest is a request for a token as a client sends one, with no body.
func tokenRequest(t *testing.T) *http.Request {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://ghcr.io/token", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	return req
}

// roundTripperFunc is a function as an http.RoundTripper.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// TestNewClient checks that the client is auth.DefaultClient but for its HTTP
// client, and that its header is a copy.
func TestNewClient(t *testing.T) {
	c := utilORAS.NewClient()
	if got, want := c.Header.Get("User-Agent"), auth.DefaultClient.Header.Get("User-Agent"); got != want {
		t.Errorf("User-Agent = %q, want %q", got, want)
	}
	if c.Cache != auth.DefaultCache {
		t.Error("Cache is not auth.DefaultCache")
	}
	if c.Client == nil || c.Client == auth.DefaultClient.Client {
		t.Error("Client is not a client of its own")
	}

	c.Header.Set("User-Agent", "changed")
	if got := auth.DefaultClient.Header.Get("User-Agent"); got == "changed" {
		t.Error("changing the header of the client changed auth.DefaultClient")
	}
}

// TestNewClient_retry reads a manifest and its blob through NewClient from a
// registry behind a bearer token service, as ghcr.io is, answers requests with
// an error, as ghcr.io and its token service at times answer a 503 for a
// while, and checks that the client asks again for what a retry may change,
// the token too, and only once for what it does not.
func TestNewClient_retry(t *testing.T) {
	tests := []struct {
		name string
		// refusals is how many requests of each kind, "token", "manifest" and
		// "blob", are answered with status before one goes through.
		refusals map[string]int
		// status is what the refused requests are answered with.
		status       int
		wantRequests map[string]int
		hasError     bool
		// wantErr is a part of the error.
		wantErr string
	}{
		{
			name:         "token unavailable twice",
			refusals:     map[string]int{"token": 2},
			status:       http.StatusServiceUnavailable,
			wantRequests: map[string]int{"token": 3, "manifest": 1, "blob": 1},
		},
		{
			name:         "token unavailable every time",
			refusals:     map[string]int{"token": 100},
			status:       http.StatusServiceUnavailable,
			wantRequests: map[string]int{"token": 5},
			hasError:     true,
			wantErr:      "response status code 503: unavailable: service unavailable",
		},
		{
			name:         "manifest unavailable once",
			refusals:     map[string]int{"manifest": 1},
			status:       http.StatusServiceUnavailable,
			wantRequests: map[string]int{"token": 1, "manifest": 2, "blob": 1},
		},
		{
			name:         "blob unavailable once",
			refusals:     map[string]int{"blob": 1},
			status:       http.StatusServiceUnavailable,
			wantRequests: map[string]int{"token": 1, "manifest": 1, "blob": 2},
		},
		{
			name:         "manifest not found, which a retry does not change",
			refusals:     map[string]int{"manifest": 100},
			status:       http.StatusNotFound,
			wantRequests: map[string]int{"token": 1, "manifest": 1},
			hasError:     true,
			wantErr:      "fetch manifest: ghcr.io/vulsio/vuls-data-db:test: not found",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// A token of its own, as the client caches tokens across reads: one
			// cached by another case is refused, which has the client ask the
			// token service for a new one.
			token := rand.Text()

			reg := registry.New()
			armed := false
			requests := make(map[string]int)
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !armed {
					reg.ServeHTTP(w, r)
					return
				}

				kind := func() string {
					switch {
					case r.URL.Path == "/token":
						return "token"
					case strings.Contains(r.URL.Path, "/manifests/"):
						return "manifest"
					case strings.Contains(r.URL.Path, "/blobs/"):
						return "blob"
					default:
						return ""
					}
				}()

				if kind != "token" && r.Header.Get("Authorization") != fmt.Sprintf("Bearer %s", token) {
					w.Header().Set("WWW-Authenticate", `Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:vulsio/vuls-data-db:pull"`)
					w.WriteHeader(http.StatusUnauthorized)
					return
				}

				if kind != "" {
					requests[kind]++
					if requests[kind] <= tt.refusals[kind] {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tt.status)
						code, message := "UNAVAILABLE", "service unavailable"
						if tt.status == http.StatusNotFound {
							code, message = "MANIFEST_UNKNOWN", "manifest unknown"
						}
						if _, err := fmt.Fprintf(w, `{"errors":[{"code":%q,"message":%q}]}`, code, message); err != nil {
							t.Errorf("write body: %v", err)
						}
						return
					}
				}

				if kind == "token" {
					w.Header().Set("Content-Type", "application/json")
					if _, err := fmt.Fprintf(w, `{"token":%q}`, token); err != nil {
						t.Errorf("write body: %v", err)
					}
					return
				}
				reg.ServeHTTP(w, r)
			}))

			originalTransport := http.DefaultTransport
			http.DefaultTransport = ts.Client().Transport
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			repo, err := remote.NewRepository("ghcr.io/vulsio/vuls-data-db:test")
			if err != nil {
				t.Fatalf("new repository: %v", err)
			}

			// Pushed with the default client, before the token service is
			// armed.
			layer := []byte("layer")
			layerDescriptor, err := oras.PushBytes(t.Context(), repo, "application/octet-stream", layer)
			if err != nil {
				t.Fatalf("push layer: %v", err)
			}
			desc, err := oras.PackManifest(t.Context(), repo, oras.PackManifestVersion1_1, "application/vnd.test", oras.PackManifestOptions{Layers: []ocispec.Descriptor{layerDescriptor}})
			if err != nil {
				t.Fatalf("pack manifest: %v", err)
			}
			if err := repo.Tag(t.Context(), desc, repo.Reference.Reference); err != nil {
				t.Fatalf("tag %q: %v", repo.Reference.Reference, err)
			}
			armed = true

			repo.Client = utilORAS.NewClient(utilORAS.WithRetryWait(time.Millisecond))
			got, err := func() ([]byte, error) {
				_, rc, err := oras.Fetch(t.Context(), repo, repo.Reference.Reference, oras.DefaultFetchOptions)
				if err != nil {
					return nil, errors.Wrap(err, "fetch manifest")
				}
				defer rc.Close()

				var manifest ocispec.Manifest
				if err := json.UnmarshalRead(rc, &manifest); err != nil {
					return nil, errors.Wrap(err, "decode manifest")
				}
				if len(manifest.Layers) != 1 {
					return nil, errors.Errorf("unexpected number of layers. expected: %d, actual: %d", 1, len(manifest.Layers))
				}

				rc, err = repo.Fetch(t.Context(), manifest.Layers[0])
				if err != nil {
					return nil, errors.Wrap(err, "fetch layer")
				}
				defer rc.Close()

				bs, err := io.ReadAll(rc)
				if err != nil {
					return nil, errors.Wrap(err, "read layer")
				}
				return bs, nil
			}()
			if diff := cmp.Diff(tt.wantRequests, requests); diff != "" {
				t.Errorf("requests. (-expected +got):\n%s", diff)
			}
			switch {
			case err != nil && !tt.hasError:
				t.Errorf("unexpected err: %v", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error = %q, want it to contain %q", err, tt.wantErr)
				}
			default:
				if !bytes.Equal(got, layer) {
					t.Errorf("layer = %q, want %q", got, layer)
				}
			}
		})
	}
}
