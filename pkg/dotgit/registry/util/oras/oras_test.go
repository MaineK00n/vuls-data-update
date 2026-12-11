package oras_test

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"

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
			wantRequests: 7,
			wantStatus:   http.StatusServiceUnavailable,
		},
		{
			name:         "unavailable every time, 2 retries",
			opts:         []utilORAS.Option{utilORAS.WithRetryMax(2)},
			statuses:     []int{http.StatusServiceUnavailable},
			wantRequests: 3,
			wantStatus:   http.StatusServiceUnavailable,
		},
		{
			name:         "unavailable every time, no retry",
			opts:         []utilORAS.Option{utilORAS.WithRetryMax(0)},
			statuses:     []int{http.StatusServiceUnavailable},
			wantRequests: 1,
			wantStatus:   http.StatusServiceUnavailable,
		},
		{
			name:         "unavailable every time, a negative number of retries",
			opts:         []utilORAS.Option{utilORAS.WithRetryMax(-1)},
			statuses:     []int{http.StatusServiceUnavailable},
			wantRequests: 1,
			wantStatus:   http.StatusServiceUnavailable,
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
// waits of about a minute in all are checked without sleeping through them:
// a second before the first retry, twice as long before each one after, give or
// take the jitter of a tenth and within a second and 32 seconds, and no retry
// after the sixth. A 404 is not retried at all.
func TestNewHTTPClient_defaultPolicy(t *testing.T) {
	tr, ok := utilORAS.NewHTTPClient().Transport.(*retry.Transport)
	if !ok {
		t.Fatalf("unexpected transport type. expected: %T, actual: %T", &retry.Transport{}, utilORAS.NewHTTPClient().Transport)
	}
	if tr.Policy == nil {
		t.Fatal("the transport has no policy of its own")
	}
	p := tr.Policy()

	unavailable := &http.Response{StatusCode: http.StatusServiceUnavailable, Request: httptest.NewRequest(http.MethodGet, "https://ghcr.io/token", nil)}
	var total time.Duration
	for attempt := range 6 {
		wait, err := p.Retry(attempt, unavailable, nil)
		if err != nil {
			t.Fatalf("Retry(%d): %v", attempt, err)
		}
		base := time.Second << attempt
		lo, hi := max(base*9/10, time.Second), min(base*11/10, 32*time.Second)
		if wait < lo || wait > hi {
			t.Errorf("Retry(%d) = %v, want between %v and %v", attempt, wait, lo, hi)
		}
		total += wait
	}
	if total < 56*time.Second || total > 67*time.Second {
		t.Errorf("total wait = %v, want about a minute", total)
	}

	if wait, err := p.Retry(6, unavailable, nil); err != nil || wait >= 0 {
		t.Errorf("Retry(6) = %v, %v, want no retry", wait, err)
	}
	if wait, err := p.Retry(0, &http.Response{StatusCode: http.StatusNotFound}, nil); err != nil || wait >= 0 {
		t.Errorf("Retry(0) of a 404 = %v, %v, want no retry", wait, err)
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
