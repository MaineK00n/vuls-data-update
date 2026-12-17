package cp_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/go-containerregistry/pkg/registry"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/cp"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/push"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/status"
)

func TestCopy(t *testing.T) {
	type args struct {
		from  string
		to    string
		token string
		opts  []cp.Option
	}
	tests := []struct {
		name    string
		args    args
		want    ocispec.Manifest
		wantErr bool
	}{
		{
			name: "copy: vuls-data-db:vuls-data-raw-example -> vuls-data-db-backup:vuls-data-raw-example",
			args: args{
				from:  "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-example",
				to:    "ghcr.io/vulsio/vuls-data-db-backup:vuls-data-raw-example",
				token: "token",
				opts:  []cp.Option{cp.WithForce(false)},
			},
			want: ocispec.Manifest{
				SchemaVersion: 2,
				MediaType:     ocispec.MediaTypeImageManifest,
				ArtifactType:  "application/vnd.vulsio.vuls-data-db.dotgit+type",
				Config:        ocispec.DescriptorEmptyJSON,
				Layers: []ocispec.Descriptor{
					{
						MediaType:   "application/vnd.vulsio.vuls-data-db.dotgit.layer.v1.tar+zstd",
						Digest:      "sha256:8c0170e9f1022dca68475b82496e665cf81e9028f7cccc572f6a5667c18cde10",
						Size:        11458,
						Annotations: map[string]string{ocispec.AnnotationTitle: "vuls-data-raw-example.tar.zst"},
					},
				},
				Annotations: map[string]string{"org.opencontainers.image.created": "2025-09-28T00:00:00Z"},
			},
		},
		{
			name: "tag: vuls-data-db:vuls-data-raw-example -> vuls-data-db:vuls-data-raw-example-copy",
			args: args{
				from:  "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-example",
				to:    "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-example-copy",
				token: "token",
				opts:  []cp.Option{cp.WithForce(false)},
			},
			want: ocispec.Manifest{
				SchemaVersion: 2,
				MediaType:     ocispec.MediaTypeImageManifest,
				ArtifactType:  "application/vnd.vulsio.vuls-data-db.dotgit+type",
				Config:        ocispec.DescriptorEmptyJSON,
				Layers: []ocispec.Descriptor{
					{
						MediaType:   "application/vnd.vulsio.vuls-data-db.dotgit.layer.v1.tar+zstd",
						Digest:      "sha256:8c0170e9f1022dca68475b82496e665cf81e9028f7cccc572f6a5667c18cde10",
						Size:        11458,
						Annotations: map[string]string{ocispec.AnnotationTitle: "vuls-data-raw-example.tar.zst"},
					},
				},
				Annotations: map[string]string{"org.opencontainers.image.created": "2025-09-28T00:00:00Z"},
			},
		},
		{
			name: "image already exists: vuls-data-db:vuls-data-raw-example -> vuls-data-db-backup:vuls-data-raw-test",
			args: args{
				from:  "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-example",
				to:    "ghcr.io/vulsio/vuls-data-db-backup:vuls-data-raw-test",
				token: "token",
				opts:  []cp.Option{cp.WithForce(false)},
			},
			want: ocispec.Manifest{
				SchemaVersion: 2,
				MediaType:     ocispec.MediaTypeImageManifest,
				ArtifactType:  "application/vnd.vulsio.vuls-data-db.dotgit+type",
				Config:        ocispec.DescriptorEmptyJSON,
				Layers: []ocispec.Descriptor{
					{
						MediaType:   "application/vnd.vulsio.vuls-data-db.dotgit.layer.v1.tar+zstd",
						Digest:      "sha256:6a7bf907559a6fae2ab74cda866462a7ea06c6dd6c94de6cfbdc951373079b1e",
						Size:        11434,
						Annotations: map[string]string{ocispec.AnnotationTitle: "vuls-data-raw-test.tar.zst"},
					},
				},
				Annotations: map[string]string{"org.opencontainers.image.created": "2025-09-28T00:00:00Z"},
			},
			wantErr: true,
		},
		{
			name: "image already exists, but force copy: vuls-data-db:vuls-data-raw-example -> vuls-data-db-backup:vuls-data-raw-test",
			args: args{
				from:  "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-example",
				to:    "ghcr.io/vulsio/vuls-data-db-backup:vuls-data-raw-test",
				token: "token",
				opts:  []cp.Option{cp.WithForce(true)},
			},
			want: ocispec.Manifest{
				SchemaVersion: 2,
				MediaType:     ocispec.MediaTypeImageManifest,
				ArtifactType:  "application/vnd.vulsio.vuls-data-db.dotgit+type",
				Config:        ocispec.DescriptorEmptyJSON,
				Layers: []ocispec.Descriptor{
					{
						MediaType:   "application/vnd.vulsio.vuls-data-db.dotgit.layer.v1.tar+zstd",
						Digest:      "sha256:8c0170e9f1022dca68475b82496e665cf81e9028f7cccc572f6a5667c18cde10",
						Size:        11458,
						Annotations: map[string]string{ocispec.AnnotationTitle: "vuls-data-raw-example.tar.zst"},
					},
				},
				Annotations: map[string]string{"org.opencontainers.image.created": "2025-09-28T00:00:00Z"},
			},
			wantErr: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The in-memory network routes every host, ghcr.io included, to
			// the test server, so the fixtures keep their production image
			// references.
			ts := httptest.NewTestServer(t, registry.New())

			originalTransport := http.DefaultTransport
			http.DefaultTransport = ts.Client().Transport
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			fr, err := remote.NewRepository(tt.args.from)
			if err != nil {
				t.Fatalf("new repository: %v", err)
			}
			tr, err := remote.NewRepository(tt.args.to)
			if err != nil {
				t.Fatalf("new repository: %v", err)
			}
			if err := push.Push(fmt.Sprintf("%s/%s:vuls-data-raw-example", fr.Reference.Registry, fr.Reference.Repository), "testdata/fixtures/vuls-data-raw-example.tar.zst", ""); err != nil {
				t.Fatalf("push to %s: %v", fmt.Sprintf("%s/%s:vuls-data-raw-example", fr.Reference.Registry, fr.Reference.Repository), err)
			}
			if err := push.Push(fmt.Sprintf("%s/%s:vuls-data-raw-test", tr.Reference.Registry, tr.Reference.Repository), "testdata/fixtures/vuls-data-raw-test.tar.zst", ""); err != nil {
				t.Fatalf("push to %s: %v", fmt.Sprintf("%s/%s:vuls-data-raw-test", tr.Reference.Registry, tr.Reference.Repository), err)
			}

			err = cp.Copy(fr.Reference.String(), tr.Reference.String(), tt.args.token, tt.args.opts...)
			switch {
			case err != nil && !tt.wantErr:
				t.Errorf("unexpected err: %v", err)
			case err == nil && tt.wantErr:
				t.Error("expected error has not occurred")
			default:
				got, err := status.Status(tr.Reference.String())
				if err != nil {
					t.Fatalf("get status of %s. err: %v", tr.Reference.String(), err)
				}

				if diff := cmp.Diff(got, tt.want, cmpopts.IgnoreFields(ocispec.Manifest{}, "Annotations")); diff != "" {
					t.Errorf("manifest mismatch (-got +want):\n%s", diff)
				}
			}
		})
	}
}

// TestCopyReference covers the two ends separately. Copy resolves the source,
// so a digest names it perfectly well. The destination is what the manifest is
// PUT under, and under a digest the version is born with no tag — the version
// an untagged-image cleanup deletes.
func TestCopyReference(t *testing.T) {
	var (
		mu       sync.Mutex
		requests int
	)
	h := registry.New()
	// The in-memory network routes every host, ghcr.io included, to the test
	// server, so the references keep their production registry.
	ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		h.ServeHTTP(w, r)
	}))

	originalTransport := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() {
		http.DefaultTransport = originalTransport
	})

	const src = "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-example"
	if err := push.Push(src, "testdata/fixtures/vuls-data-raw-example.tar.zst", ""); err != nil {
		t.Fatalf("push to %s: %v", src, err)
	}

	repo, err := remote.NewRepository(src)
	if err != nil {
		t.Fatalf("new repository: %v", err)
	}
	desc, err := repo.Resolve(context.TODO(), repo.Reference.Reference)
	if err != nil {
		t.Fatalf("resolve %s: %v", src, err)
	}

	if err := cp.Copy(fmt.Sprintf("ghcr.io/vulsio/vuls-data-db@%s", desc.Digest), "ghcr.io/vulsio/vuls-data-db-backup:vuls-data-raw-example", "token"); err != nil {
		t.Errorf("Copy() from a digest: %v", err)
	}

	// A repository the digest is not in, so that nothing but the destination
	// reference itself can turn this copy away.
	mu.Lock()
	requests = 0
	mu.Unlock()

	if err := cp.Copy(src, fmt.Sprintf("ghcr.io/vulsio/vuls-data-db-archive@%s", desc.Digest), "token"); err == nil {
		t.Error("Copy() to a digest: error = nil, want an error")
	}

	mu.Lock()
	defer mu.Unlock()
	if requests != 0 {
		t.Errorf("Copy() made %d requests, want none before the destination is rejected", requests)
	}
}

// TestCopy_retry answers requests for the manifest of the source, or of the
// destination, with a 503, as ghcr.io at times does for a while, and checks
// that Copy asks again as many times as WithRetry sets, 4 by default, after the
// waits that WithRetryWait sets. The source and the destination are read
// through clients of their own, and both have to get the options.
func TestCopy_retry(t *testing.T) {
	const (
		from = "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-example"
		to   = "ghcr.io/vulsio/vuls-data-db-backup:vuls-data-raw-example"
	)
	tests := []struct {
		name string
		// repository is the one whose manifest requests are refused.
		repository string
		// refusals is how many of them are answered with a 503 before one goes
		// through.
		refusals int
		// opts are given after WithRetryWait(time.Millisecond).
		opts        []cp.Option
		wantRefused int
		wantErr     bool
	}{
		{
			name:        "source unavailable once",
			repository:  "vulsio/vuls-data-db",
			refusals:    1,
			wantRefused: 1,
		},
		{
			name:        "source unavailable every time",
			repository:  "vulsio/vuls-data-db",
			refusals:    100,
			wantRefused: 5,
			wantErr:     true,
		},
		{
			name:        "source unavailable every time, 2 retries",
			repository:  "vulsio/vuls-data-db",
			refusals:    100,
			opts:        []cp.Option{cp.WithRetry(2)},
			wantRefused: 3,
			wantErr:     true,
		},
		{
			name:        "source unavailable once, no retry",
			repository:  "vulsio/vuls-data-db",
			refusals:    1,
			opts:        []cp.Option{cp.WithRetry(0)},
			wantRefused: 1,
			wantErr:     true,
		},
		{
			name:        "destination unavailable once",
			repository:  "vulsio/vuls-data-db-backup",
			refusals:    1,
			wantRefused: 1,
		},
		{
			name:        "destination unavailable every time, 2 retries",
			repository:  "vulsio/vuls-data-db-backup",
			refusals:    100,
			opts:        []cp.Option{cp.WithRetry(2)},
			wantRefused: 3,
			wantErr:     true,
		},
		{
			name:        "destination unavailable once, no retry",
			repository:  "vulsio/vuls-data-db-backup",
			refusals:    1,
			opts:        []cp.Option{cp.WithRetry(0)},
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
				if armed && strings.HasPrefix(r.URL.Path, fmt.Sprintf("/v2/%s/manifests/", tt.repository)) && refused < tt.refusals {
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

			if err := push.Push(from, "testdata/fixtures/vuls-data-raw-example.tar.zst", ""); err != nil {
				t.Fatalf("push to %s: %v", from, err)
			}
			armed = true

			start := time.Now()
			err := cp.Copy(from, to, "token", append([]cp.Option{cp.WithRetryWait(time.Millisecond)}, tt.opts...)...)
			// The first wait is 5 seconds by default, give or take a tenth.
			if elapsed := time.Since(start); elapsed > 4*time.Second {
				t.Errorf("Copy() took %v, as if the wait of WithRetryWait had not reached the client", elapsed)
			}
			if refused != tt.wantRefused {
				t.Errorf("Copy() was refused %d times, want %d", refused, tt.wantRefused)
			}
			if (err != nil) != tt.wantErr {
				t.Errorf("Copy() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
