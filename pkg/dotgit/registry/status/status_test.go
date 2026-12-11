package status_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/go-containerregistry/pkg/registry"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/push"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/status"
)

func TestStatus(t *testing.T) {
	type args struct {
		repository string
	}
	tests := []struct {
		name    string
		args    args
		want    ocispec.Manifest
		wantErr bool
	}{
		{
			name: "happy",
			args: args{
				repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-test",
			},
			want: ocispec.Manifest{
				SchemaVersion: 2,
				MediaType:     ocispec.MediaTypeImageManifest,
				ArtifactType:  "application/vnd.vulsio.vuls-data-db.dotgit+type",
				Config:        ocispec.DescriptorEmptyJSON,
				Layers: []ocispec.Descriptor{
					{
						MediaType:   "application/vnd.vulsio.vuls-data-db.dotgit.layer.v1.tar+zstd",
						Digest:      "sha256:6d7d8bb5bf7c01b007c53a0e44625f69c6ee121c87a92cdabd35cdcb99b3fa2f",
						Size:        11917,
						Annotations: map[string]string{ocispec.AnnotationTitle: "vuls-data-raw-test.tar.zst"},
					},
				},
				Annotations: map[string]string{"org.opencontainers.image.created": "2025-09-03T16:21:59Z"},
			},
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

			repo, err := remote.NewRepository(tt.args.repository)
			if err != nil {
				t.Fatalf("new repository: %v", err)
			}
			if err := setup(repo.Reference.String()); err != nil {
				t.Fatalf("setup(): %v", err)
			}

			got, err := status.Status(repo.Reference.String())
			if (err != nil) != tt.wantErr {
				t.Errorf("Status() error = %v, wantErr %v", err, tt.wantErr)
				return
			}

			if diff := cmp.Diff(got, tt.want, cmpopts.IgnoreFields(ocispec.Manifest{}, "Annotations")); diff != "" {
				t.Errorf("manifest mismatch (-got +want):\n%s", diff)
				return
			}
		})
	}
}

// setup puts the image there the way vuls-data-update puts one there, rather
// than assembling an equivalent by hand.
func setup(image string) error {
	if err := push.Push(image, "testdata/fixtures/vuls-data-raw-test.tar.zst", "gho_xxx"); err != nil {
		return errors.Wrapf(err, "push %q", image)
	}

	return nil
}

// TestStatus_retry answers requests for the manifest with a 503, as ghcr.io at
// times does for a while, and checks that Status asks again as many times as
// WithRetry sets, 4 by default, after the waits that WithRetryWait sets.
func TestStatus_retry(t *testing.T) {
	tests := []struct {
		name string
		// refusals is how many requests for the manifest are answered with a
		// 503 before one goes through.
		refusals int
		// opts are given after WithRetryWait(time.Millisecond).
		opts        []status.Option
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
			opts:        []status.Option{status.WithRetry(2)},
			wantRefused: 3,
			wantErr:     true,
		},
		{
			name:        "unavailable once, no retry",
			refusals:    1,
			opts:        []status.Option{status.WithRetry(0)},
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

			image := "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-test"
			if err := setup(image); err != nil {
				t.Fatalf("setup(): %v", err)
			}
			armed = true

			start := time.Now()
			_, err := status.Status(image, append([]status.Option{status.WithRetryWait(time.Millisecond)}, tt.opts...)...)
			// The first wait is 5 seconds by default, give or take a tenth.
			if elapsed := time.Since(start); elapsed > 4*time.Second {
				t.Errorf("Status() took %v, as if the wait of WithRetryWait had not reached the client", elapsed)
			}
			if refused != tt.wantRefused {
				t.Errorf("Status() was refused %d times, want %d", refused, tt.wantRefused)
			}
			if (err != nil) != tt.wantErr {
				t.Errorf("Status() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
