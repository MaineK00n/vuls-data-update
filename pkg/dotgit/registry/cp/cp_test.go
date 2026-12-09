package cp_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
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

// TestCopyMount copies between repositories that keep their blobs apart, as on
// ghcr.io, and checks that the blobs are mounted from the source when both are
// on one registry, rather than downloaded and uploaded again, and that they are
// copied as before otherwise, a mount the registry refuses included.
func TestCopyMount(t *testing.T) {
	tests := []struct {
		name string
		from string
		to   string
		// answer is what the registry answers a request to mount a blob
		// with: http.StatusCreated when it mounts the blob,
		// http.StatusAccepted when it starts an upload instead, as the
		// in-memory registry does, which does not mount, and another status
		// when it refuses.
		answer        int
		wantMounts    int
		wantDownloads int
		wantUploads   int
	}{
		{
			name:       "mounted",
			from:       "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-example",
			to:         "ghcr.io/vulsio/vuls-data-db-backup:vuls-data-raw-example",
			answer:     http.StatusCreated,
			wantMounts: 2,
		},
		{
			name:          "not mounted by the registry",
			from:          "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-example",
			to:            "ghcr.io/vulsio/vuls-data-db-backup:vuls-data-raw-example",
			answer:        http.StatusAccepted,
			wantMounts:    2,
			wantDownloads: 2,
			wantUploads:   2,
		},
		{
			name:          "refused by the registry",
			from:          "ghcr.io/vulsio/vuls-data-db:vuls-data-raw-example",
			to:            "ghcr.io/vulsio/vuls-data-db-backup:vuls-data-raw-example",
			answer:        http.StatusForbidden,
			wantMounts:    2,
			wantDownloads: 2,
			wantUploads:   2,
		},
		{
			// oras sends the requests for docker.io to registry-1.docker.io.
			name:       "mounted on one registry by two names",
			from:       "docker.io/vulsio/vuls-data-db:vuls-data-raw-example",
			to:         "registry-1.docker.io/vulsio/vuls-data-db-backup:vuls-data-raw-example",
			answer:     http.StatusCreated,
			wantMounts: 2,
		},
		{
			name:          "on another registry",
			from:          "example.com/vulsio/vuls-data-db:vuls-data-raw-example",
			to:            "ghcr.io/vulsio/vuls-data-db-backup:vuls-data-raw-example",
			answer:        http.StatusCreated,
			wantDownloads: 2,
			wantUploads:   2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blobs := &repoBlobs{m: make(map[string]map[string][]byte)}
			h := registry.New(registry.WithBlobHandler(blobs))
			var (
				mu                         sync.Mutex
				mounts, downloads, uploads int
			)
			// The in-memory network routes every host, ghcr.io included, to
			// the test server, so the references keep their production
			// registry.
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				repo, rest, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v2/"), "/blobs/")
				if !ok {
					h.ServeHTTP(w, r)
					return
				}

				mu.Lock()
				switch {
				case r.Method == http.MethodPost && r.URL.Query().Has("mount"):
					mounts++
				case r.Method == http.MethodGet && !strings.HasPrefix(rest, "uploads/"):
					downloads++
				case r.Method == http.MethodPut && strings.HasPrefix(rest, "uploads/"):
					uploads++
				}
				mu.Unlock()

				if r.Method == http.MethodPost && r.URL.Query().Has("mount") {
					switch tt.answer {
					case http.StatusCreated:
						if blobs.mount(r.URL.Query().Get("from"), repo, r.URL.Query().Get("mount")) {
							w.Header().Set("Location", fmt.Sprintf("/v2/%s/blobs/%s", repo, r.URL.Query().Get("mount")))
							w.Header().Set("Docker-Content-Digest", r.URL.Query().Get("mount"))
							w.WriteHeader(http.StatusCreated)
							return
						}
					case http.StatusAccepted:
						// The in-memory registry starts an upload, as it
						// does not mount.
					default:
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tt.answer)
						if _, err := io.WriteString(w, `{"errors":[{"code":"DENIED","message":"requested access to the resource is denied"}]}`); err != nil {
							t.Errorf("write body: %v", err)
						}
						return
					}
				}
				h.ServeHTTP(w, r)
			}))

			originalTransport := http.DefaultTransport
			http.DefaultTransport = ts.Client().Transport
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			if err := push.Push(tt.from, "testdata/fixtures/vuls-data-raw-example.tar.zst", ""); err != nil {
				t.Fatalf("push to %s: %v", tt.from, err)
			}
			mu.Lock()
			mounts, downloads, uploads = 0, 0, 0
			mu.Unlock()

			if err := cp.Copy(tt.from, tt.to, "token"); err != nil {
				t.Fatalf("Copy() error: %v", err)
			}

			mu.Lock()
			if mounts != tt.wantMounts || downloads != tt.wantDownloads || uploads != tt.wantUploads {
				t.Errorf("Copy() asked to mount %d blobs, downloaded %d and uploaded %d, want %d, %d and %d", mounts, downloads, uploads, tt.wantMounts, tt.wantDownloads, tt.wantUploads)
			}
			mu.Unlock()

			want, err := status.Status(tt.from)
			if err != nil {
				t.Fatalf("get status of %s. err: %v", tt.from, err)
			}
			got, err := status.Status(tt.to)
			if err != nil {
				t.Fatalf("get status of %s. err: %v", tt.to, err)
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("manifest mismatch (-want +got):\n%s", diff)
			}

			tr, err := remote.NewRepository(tt.to)
			if err != nil {
				t.Fatalf("new repository: %v", err)
			}
			for _, d := range append([]ocispec.Descriptor{got.Config}, got.Layers...) {
				exists, err := tr.Exists(t.Context(), d)
				if err != nil {
					t.Fatalf("check %s in %s. err: %v", d.Digest, tt.to, err)
				}
				if !exists {
					t.Errorf("blob %s is not in %s", d.Digest, tt.to)
				}
			}
		})
	}
}

// repoBlobs is a blob store of the in-memory registry that keeps the blobs of
// each repository apart, as ghcr.io does. The one the registry has by default
// keeps them together, so a blob pushed to one repository is in every other
// one already, and a copy has none to mount or upload.
//
// The registry takes the name of the repository from the path, and the path
// of an upload, /v2/<name>/blobs/uploads/<id>, has one element more than that
// of a blob, so it names the repository of an upload <name>/blobs.
type repoBlobs struct {
	mu sync.Mutex
	m  map[string]map[string][]byte // repository, then digest
}

func (b *repoBlobs) Get(_ context.Context, repo string, h v1.Hash) (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	bs, ok := b.m[strings.TrimSuffix(repo, "/blobs")][h.String()]
	if !ok {
		return nil, registry.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(bs)), nil
}

func (b *repoBlobs) Put(_ context.Context, repo string, h v1.Hash, rc io.ReadCloser) error {
	defer rc.Close()

	bs, err := io.ReadAll(rc)
	if err != nil {
		return errors.Wrapf(err, "read %s", h)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	repo = strings.TrimSuffix(repo, "/blobs")
	if b.m[repo] == nil {
		b.m[repo] = make(map[string][]byte)
	}
	b.m[repo][h.String()] = bs
	return nil
}

// mount puts the blob digest of from in repo, as a registry that mounts does,
// and reports whether from has it.
func (b *repoBlobs) mount(from, repo, digest string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	bs, ok := b.m[from][digest]
	if !ok {
		return false
	}
	if b.m[repo] == nil {
		b.m[repo] = make(map[string][]byte)
	}
	b.m[repo][digest] = bs
	return true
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
