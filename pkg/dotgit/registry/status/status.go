package status

import (
	"context"
	"encoding/json/v2"
	"slices"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/registry/remote"

	utilORAS "github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/util/oras"
)

type options struct {
	retry     int
	retryWait time.Duration
}

type Option interface {
	apply(*options)
}

type retryOption int

func (r retryOption) apply(opts *options) {
	opts.retry = int(r)
}

// WithRetry sets the number of retries of a request to the registry, or its
// token service, that failed before an answer or was answered with an error a
// retry may change, 4 by default. 0, or less, retries nothing.
func WithRetry(retry int) Option {
	return retryOption(retry)
}

type retryWaitOption time.Duration

func (w retryWaitOption) apply(opts *options) {
	opts.retryWait = time.Duration(w)
}

// WithRetryWait sets the wait before the first retry, 5 seconds by default.
// Each retry after waits twice as long as the one before. 0, or less, retries
// at once.
func WithRetryWait(wait time.Duration) Option {
	return retryWaitOption(wait)
}

func Status(repository string, opts ...Option) (ocispec.Manifest, error) {
	options := &options{
		retry:     4,
		retryWait: 5 * time.Second,
	}

	for _, opt := range opts {
		opt.apply(options)
	}

	ctx := context.TODO()

	repo, err := remote.NewRepository(repository)
	if err != nil {
		return ocispec.Manifest{}, errors.Wrapf(err, "create client for %s", repository)
	}
	if repo.Reference.Reference == "" {
		return ocispec.Manifest{}, errors.Errorf("unexpected repository format. expected: %q, actual: %q", []string{"<repository>@<digest>", "<repository>:<tag>", "<repository>:<tag>@<digest>"}, repository)
	}
	repo.Client = utilORAS.NewClient(utilORAS.WithRetryWait(options.retryWait), utilORAS.WithRetry(options.retry))

	_, r, err := oras.Fetch(ctx, repo, repo.Reference.Reference, oras.DefaultFetchOptions)
	if err != nil {
		return ocispec.Manifest{}, errors.Wrap(err, "fetch manifest")
	}
	defer r.Close()

	var manifest ocispec.Manifest
	if err := json.UnmarshalRead(r, &manifest); err != nil {
		return ocispec.Manifest{}, errors.Wrap(err, "decode manifest")
	}

	if !slices.ContainsFunc(manifest.Layers, func(l ocispec.Descriptor) bool {
		return l.MediaType == "application/vnd.vulsio.vuls-data-db.dotgit.layer.v1.tar+zstd"
	}) {
		return ocispec.Manifest{}, errors.Errorf("not found digest and filename from layers, actual layers: %#v", manifest.Layers)
	}

	return manifest, nil
}
