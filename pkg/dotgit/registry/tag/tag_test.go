package tag_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"

	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/tag"
)

func TestTag(t *testing.T) {
	type args struct {
		imageRef string
		newTag   string
		token    string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "happy",
			args: args{
				imageRef: "ghcr.io/test-owner/test-pack:existing-tag",
				newTag:   "new-tag",
				token:    "token",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo, _, _ := strings.Cut(strings.TrimPrefix(tt.args.imageRef, "ghcr.io/"), ":")
			ts := httptest.NewTestServer(t, registry.New())

			originalTransport := http.DefaultTransport
			http.DefaultTransport = ts.Client().Transport
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			for tag, content := range map[string]string{
				"existing-tag": "bar",
				"another-tag":  "foo",
			} {
				u, err := url.Parse(fmt.Sprintf("%s/v2/%s/manifests/%s", ts.URL, repo, tag))
				if err != nil {
					t.Fatalf("parse url: %v", err)
				}
				req, err := http.NewRequest(http.MethodPut, u.String(), io.NopCloser(strings.NewReader(content)))
				if err != nil {
					t.Fatalf("create request: %v", err)
				}
				req.Header.Set("Content-Type", "text/plain")
				resp, err := ts.Client().Do(req)
				if err != nil {
					t.Fatalf("put manifest: %v", err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusCreated {
					t.Fatalf("unexpected status: %d", resp.StatusCode)
				}
			}

			err := tag.Tag(tt.args.imageRef, tt.args.newTag, tt.args.token)
			if (err != nil) != tt.wantErr {
				t.Errorf("Tag() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			u, err := url.Parse(fmt.Sprintf("%s/v2/%s/manifests/%s", ts.URL, repo, tt.args.newTag))
			if err != nil {
				t.Fatalf("parse url: %v", err)
			}
			req, err := http.NewRequest(http.MethodGet, u.String(), nil)
			if err != nil {
				t.Errorf("create request: %v", err)
			}
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatalf("put manifest: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("unexpected status: %d", resp.StatusCode)
			}
		})
	}
}

// TestTag_retry answers requests for the manifest with a 503, as ghcr.io at
// times does for a while, and checks that Tag asks again as many times as
// WithRetry sets, 4 by default, after the waits that WithRetryWait sets.
func TestTag_retry(t *testing.T) {
	tests := []struct {
		name string
		// refusals is how many requests for a manifest are answered with a 503
		// before one goes through.
		refusals int
		// opts are given after WithRetryWait(time.Millisecond).
		opts        []tag.Option
		wantRefused int
		wantErr     bool
	}{
		{
			name:        "unavailable once",
			refusals:    1,
			wantRefused: 1,
		},
		{
			name:        "unavailable every time",
			refusals:    100,
			wantRefused: 5,
			wantErr:     true,
		},
		{
			name:        "unavailable every time, 2 retries",
			refusals:    100,
			opts:        []tag.Option{tag.WithRetry(2)},
			wantRefused: 3,
			wantErr:     true,
		},
		{
			name:        "unavailable once, no retry",
			refusals:    1,
			opts:        []tag.Option{tag.WithRetry(0)},
			wantRefused: 1,
			wantErr:     true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg := registry.New()
			armed := false
			refused := 0
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if armed && strings.Contains(r.URL.Path, "/manifests/") && refused < tt.refusals {
					refused++
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					if _, err := fmt.Fprint(w, `{"errors":[{"code":"UNAVAILABLE","message":"service unavailable"}]}`); err != nil {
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

			req, err := http.NewRequest(http.MethodPut, fmt.Sprintf("%s/v2/test-owner/test-pack/manifests/existing-tag", ts.URL), strings.NewReader("bar"))
			if err != nil {
				t.Fatalf("create request: %v", err)
			}
			req.Header.Set("Content-Type", "text/plain")
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatalf("put manifest: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusCreated {
				t.Fatalf("unexpected status: %d", resp.StatusCode)
			}
			armed = true

			start := time.Now()
			err = tag.Tag("ghcr.io/test-owner/test-pack:existing-tag", "new-tag", "token", append([]tag.Option{tag.WithRetryWait(time.Millisecond)}, tt.opts...)...)
			// The first wait is 5 seconds by default, give or take a tenth.
			if elapsed := time.Since(start); elapsed > 4*time.Second {
				t.Errorf("Tag() took %v, as if the wait of WithRetryWait had not reached the client", elapsed)
			}
			if refused != tt.wantRefused {
				t.Errorf("Tag() was refused %d times, want %d", refused, tt.wantRefused)
			}
			if (err != nil) != tt.wantErr {
				t.Errorf("Tag() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
