package tag

import (
	"context"
	"log/slog"
	"time"

	"github.com/pkg/errors"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"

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

func Tag(imageRef, newTag, token string, opts ...Option) error {
	options := &options{
		retry:     4,
		retryWait: 5 * time.Second,
	}

	for _, opt := range opts {
		opt.apply(options)
	}

	slog.Info("Tag dotgit", slog.String("image", imageRef), slog.String("tag", newTag))

	repo, err := remote.NewRepository(imageRef)
	if err != nil {
		return errors.Wrapf(err, "create client for %s", imageRef)
	}
	if repo.Reference.Reference == "" {
		return errors.Errorf("unexpected image format. expected: %q, actual: %q", []string{"<repository>@<digest>", "<repository>:<tag>", "<repository>:<tag>@<digest>"}, imageRef)
	}

	repo.Client = &auth.Client{
		Client: utilORAS.NewHTTPClient(utilORAS.WithRetryWait(options.retryWait), utilORAS.WithRetry(options.retry)),
		Cache:  auth.NewCache(),
		Credential: auth.StaticCredential(repo.Reference.Host(), auth.Credential{
			Username: "user", // Any string but empty
			Password: token,
		}),
	}

	if _, err := oras.Tag(context.TODO(), repo, repo.Reference.Reference, newTag); err != nil {
		return errors.Wrapf(err, "tag %s as %s", repo.Reference.Reference, newTag)
	}

	return nil
}
