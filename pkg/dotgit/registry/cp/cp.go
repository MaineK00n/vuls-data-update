package cp

import (
	"context"
	"time"

	"github.com/pkg/errors"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"

	utilORAS "github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/util/oras"
)

type options struct {
	force     bool
	retry     int
	retryWait time.Duration
}

type Option interface {
	apply(*options)
}

type forceOption bool

func (f forceOption) apply(opts *options) {
	opts.force = bool(f)
}

func WithForce(force bool) Option {
	return forceOption(force)
}

type retryOption int

func (r retryOption) apply(opts *options) {
	opts.retry = int(r)
}

// WithRetry sets the number of retries of a request to the registry, or its
// token service, that failed before an answer or was answered with an error a
// retry may change, 4 by default, of the source and of the destination alike.
// 0, or less, retries nothing.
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

func Copy(from, to, token string, opts ...Option) error {
	options := &options{
		force:     false,
		retry:     4,
		retryWait: 5 * time.Second,
	}

	for _, opt := range opts {
		opt.apply(options)
	}

	ctx := context.TODO()

	fr, err := remote.NewRepository(from)
	if err != nil {
		return errors.Wrapf(err, "create client for %s", from)
	}
	if fr.Reference.Reference == "" {
		return errors.Errorf("unexpected repository format. expected: %q, actual: %q", []string{"<repository>@<digest>", "<repository>:<tag>", "<repository>:<tag>@<digest>"}, from)
	}
	fr.Client = utilORAS.NewClient(utilORAS.WithRetryWait(options.retryWait), utilORAS.WithRetry(options.retry))

	tr, err := remote.NewRepository(to)
	if err != nil {
		return errors.Wrapf(err, "create client for %s", to)
	}
	// Copy resolves the source, so a digest names it perfectly well, but the
	// destination reference is what the manifest is PUT under. Only a tag will
	// do: under a digest the version is born with no tag, which is what a
	// cleanup deletes.
	if err := tr.Reference.ValidateReferenceAsTag(); err != nil {
		return errors.Wrapf(err, "unexpected repository format. expected: %q, actual: %q", []string{"<repository>:<tag>"}, to)
	}

	tr.Client = &auth.Client{
		Client: utilORAS.NewHTTPClient(utilORAS.WithRetryWait(options.retryWait), utilORAS.WithRetry(options.retry)),
		Cache:  auth.NewCache(),
		Credential: auth.StaticCredential(tr.Reference.Host(), auth.Credential{
			Username: "user", // Any string but empty
			Password: token,
		}),
	}

	if !options.force {
		_, err := tr.Resolve(ctx, tr.Reference.Reference)
		if err == nil {
			return errors.Errorf("tag %q already exists in %q", tr.Reference.Reference, tr.Reference.Repository)
		}
		if !errors.Is(err, errdef.ErrNotFound) {
			return errors.Wrap(err, "check existing tags")
		}
	}

	if _, err := oras.Copy(ctx, fr, fr.Reference.Reference, tr, tr.Reference.Reference, oras.DefaultCopyOptions); err != nil {
		return errors.Wrapf(err, "copy from %q to %q", from, to)
	}

	return nil
}
