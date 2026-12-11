package untag_test

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/opencontainers/go-digest"

	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/ls"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/untag"
)

type manifest struct {
	id     uint32
	digest string
}

type user struct {
	Login string `json:"login"`
	Type  string `json:"type"`
}

func TestUntag(t *testing.T) {
	type args struct {
		imageRef string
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
				token:    "token",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo, _, _ := strings.Cut(strings.TrimPrefix(tt.args.imageRef, "ghcr.io/"), ":")
			owner, pack, _ := strings.Cut(repo, "/")
			ms := make(map[string]manifest)
			tag2digest := make(map[string]string)

			var (
				mu              sync.Mutex
				manifestPutRefs []string
			)

			reg := registry.New()

			h := func(w http.ResponseWriter, r *http.Request) {
				if ref, ok := strings.CutPrefix(r.URL.Path, fmt.Sprintf("/v2/%s/%s/manifests/", owner, pack)); ok && r.Method == http.MethodPut {
					mu.Lock()
					manifestPutRefs = append(manifestPutRefs, ref)
					mu.Unlock()
				}

				switch {
				case r.URL.Path == fmt.Sprintf("/users/%s", owner):
					switch r.Method {
					case http.MethodGet:
						w.WriteHeader(http.StatusOK)
						if err := json.MarshalWrite(w, user{Login: owner, Type: "Organization"}); err != nil {
							t.Errorf("write response: %v", err)
						}
					default:
						t.Errorf("unexpected request received. method: %s, URL: %s", r.Method, r.URL.String())
						http.Error(w, "Bad Request", http.StatusBadRequest)
					}
				case strings.HasPrefix(r.URL.Path, fmt.Sprintf("/orgs/%s/packages/container/%s/versions", owner, pack)):
					switch r.Method {
					case http.MethodGet:
						vs := make([]ls.Version, 0, len(ms))
						tags := make(map[string][]string)
						for t, d := range tag2digest {
							tags[d] = append(tags[d], t)
						}
						for d, m := range ms {
							vs = append(vs, ls.Version{
								ID:   int(m.id),
								Name: d,
								URL:  fmt.Sprintf("https://api.github.com/orgs/%s/packages/container/%s/versions/%d", owner, pack, m.id),
								Metadata: &ls.Metadata{
									PackageType: "container",
									Container: &ls.Container{
										Tags: tags[d],
									},
								},
							})
						}

						w.WriteHeader(http.StatusOK)
						if err := json.MarshalWrite(w, vs); err != nil {
							t.Errorf("write response: %v", err)
						}
					case http.MethodDelete:
						id := strings.TrimPrefix(r.URL.Path, fmt.Sprintf("/orgs/%s/packages/container/%s/versions/", owner, pack))
						maps.DeleteFunc(ms, func(d string, m manifest) bool {
							return fmt.Sprintf("%d", m.id) == id
						})

						w.WriteHeader(http.StatusNoContent)
					default:
						http.Error(w, "Bad Request", http.StatusBadRequest)
					}

				case strings.HasPrefix(r.URL.Path, fmt.Sprintf("/v2/%s/%s/manifests/sha256:", owner, pack)):
					d := strings.TrimPrefix(r.URL.Path, fmt.Sprintf("/v2/%s/%s/manifests/", owner, pack))
					switch r.Method {
					case http.MethodPut:
						if _, ok := ms[d]; !ok {
							ms[d] = manifest{
								id:     uint32(len(ms) + 1),
								digest: d,
							}
						}
					default:
					}
					reg.ServeHTTP(w, r)

				case strings.HasPrefix(r.URL.Path, fmt.Sprintf("/v2/%s/%s/manifests/", owner, pack)):
					switch r.Method {
					case http.MethodPut:
						bs, err := io.ReadAll(r.Body)
						if err != nil {
							http.Error(w, "Bad Request", http.StatusBadRequest)
							return
						}
						d := digest.FromBytes(bs).String()
						r.Body = io.NopCloser(bytes.NewReader(bs))

						if _, ok := ms[d]; !ok {
							ms[d] = manifest{
								id:     uint32(len(ms) + 1), // assume manifest is deleted only once and at last
								digest: d,
							}
						}

						tag2digest[strings.TrimPrefix(r.URL.Path, fmt.Sprintf("/v2/%s/%s/manifests/", owner, pack))] = d
					default:
					}
					reg.ServeHTTP(w, r)
				default:
					reg.ServeHTTP(w, r)
				}
			}

			ts := httptest.NewTestServer(t, http.HandlerFunc(h))

			originalTransport := http.DefaultTransport
			http.DefaultTransport = ts.Client().Transport
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			for tag, content := range map[string]string{
				"not-to-be-deleted": "foo",
				"existing-tag":      "bar",
			} {
				u, err := url.Parse(fmt.Sprintf("%s/v2/%s/%s/manifests/%s", ts.URL, owner, pack, tag))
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

			mu.Lock()
			manifestPutRefs = nil
			mu.Unlock()

			err := untag.Untag(tt.args.imageRef, tt.args.token, untag.WithHTTPClient(ts.Client()))
			if (err != nil) != tt.wantErr {
				t.Errorf("Untag() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			// The dummy takes the tag over in one PUT. Putting it under its
			// digest first would leave it an untagged version until the tag PUT
			// lands, which a cleanup listing the package in that window deletes
			// before deleteDummy can.
			_, tag, _ := strings.Cut(strings.TrimPrefix(tt.args.imageRef, "ghcr.io/"), ":")
			mu.Lock()
			gotManifestPuts := manifestPutRefs
			mu.Unlock()
			if !slices.Equal(gotManifestPuts, []string{tag}) {
				t.Errorf("Untag() manifest PUT references = %v, want %v", gotManifestPuts, []string{tag})
			}

			rs, err := ls.List([]ls.Repository{{Type: "orgs", Registry: "ghcr.io", Owner: owner, Package: pack}}, tt.args.token, ls.WithHTTPClient(ts.Client()))
			if err != nil {
				t.Errorf("List() error = %v", err)
				return
			}

			if slices.IndexFunc(rs, func(r ls.Response) bool { return r.Name == tt.args.imageRef }) != -1 {
				t.Errorf("tag still exists. tag: %s", tt.args.imageRef)
			}

			if slices.IndexFunc(rs, func(r ls.Response) bool { return r.Name == fmt.Sprintf("ghcr.io/%s/%s:not-to-be-deleted", owner, pack) }) == -1 {
				t.Errorf("wrong tag deleted. tag: %s", fmt.Sprintf("ghcr.io/%s/%s:not-to-be-deleted", owner, pack))
			}
		})
	}
}

// TestUntag_retry answers requests for the manifest under the tag with a 503,
// as ghcr.io at times does for a while, and checks that Untag asks again as
// many times as WithRetry sets, 4 by default, after the waits that
// WithRetryWait sets. Every case fails before Untag moves the tag, so that
// only the account type needs an answer from the GitHub API; TestUntag covers
// the rest.
func TestUntag_retry(t *testing.T) {
	tests := []struct {
		name string
		// opts are given after WithHTTPClient and WithRetryWait(time.Millisecond).
		opts        []untag.Option
		wantRefused int
	}{
		{
			name:        "unavailable every time",
			wantRefused: 5,
		},
		{
			name:        "unavailable every time, 2 retries",
			opts:        []untag.Option{untag.WithRetry(2)},
			wantRefused: 3,
		},
		{
			name:        "unavailable every time, no retry",
			opts:        []untag.Option{untag.WithRetry(0)},
			wantRefused: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			refused := 0
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/users/test-owner":
					if err := json.MarshalWrite(w, user{Login: "test-owner", Type: "Organization"}); err != nil {
						t.Errorf("write response: %v", err)
					}
				case strings.HasPrefix(r.URL.Path, "/v2/test-owner/test-pack/manifests/"):
					refused++
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					if _, err := fmt.Fprint(w, `{"errors":[{"code":"UNAVAILABLE","message":"service unavailable"}]}`); err != nil {
						t.Errorf("write body: %v", err)
					}
				default:
					t.Errorf("unexpected request received. method: %s, URL: %s", r.Method, r.URL.String())
					http.Error(w, "Bad Request", http.StatusBadRequest)
				}
			}))

			originalTransport := http.DefaultTransport
			http.DefaultTransport = ts.Client().Transport
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			start := time.Now()
			err := untag.Untag("ghcr.io/test-owner/test-pack:existing-tag", "token", append([]untag.Option{untag.WithHTTPClient(ts.Client()), untag.WithRetryWait(time.Millisecond)}, tt.opts...)...)
			// The first wait is 5 seconds by default, give or take a tenth.
			if elapsed := time.Since(start); elapsed > 4*time.Second {
				t.Errorf("Untag() took %v, as if the wait of WithRetryWait had not reached the client", elapsed)
			}
			if refused != tt.wantRefused {
				t.Errorf("Untag() was refused %d times, want %d", refused, tt.wantRefused)
			}
			if err == nil {
				t.Error("expected error has not occurred")
			}
		})
	}
}
