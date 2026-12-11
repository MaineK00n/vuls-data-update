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

	utilOras "github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/util/oras"
)

// TestNewHTTPClient answers a request with the given statuses, one per
// request and the last one for every request after, and checks how many times
// the client sends it and what it gives back.
func TestNewHTTPClient(t *testing.T) {
	tests := []struct {
		name         string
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

			resp, err := utilOras.NewHTTPClient(utilOras.WithRetryWait(time.Millisecond)).Get("https://ghcr.io/v2/vulsio/vuls-data-db/manifests/vuls-data-raw-test")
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

	resp, err := utilOras.NewHTTPClient(utilOras.WithRetryWait(time.Millisecond)).Get("https://pkg-containers.githubusercontent.com/ghcr1/blobs/sha256:00?sig=secret")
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
	c := utilOras.NewClient()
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
