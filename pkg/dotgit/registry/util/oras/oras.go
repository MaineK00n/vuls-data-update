// Package oras holds what the dotgit commands share to talk to an OCI registry,
// such as ghcr.io, through oras.
package oras

import (
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"time"

	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"
)

type options struct {
	retryWait time.Duration
	retry     int
}

type Option interface {
	apply(*options)
}

type retryWaitOption time.Duration

func (w retryWaitOption) apply(opts *options) {
	opts.retryWait = max(time.Duration(w), 0)
}

// WithRetryWait sets the wait before the first retry, 5 seconds by default.
// Each retry after waits twice as long as the one before. 0, or less, retries
// at once.
func WithRetryWait(wait time.Duration) Option {
	return retryWaitOption(wait)
}

type retryOption int

func (r retryOption) apply(opts *options) {
	opts.retry = max(int(r), 0)
}

// WithRetry sets the number of retries of a request that the registry, or its
// token service, answered with an error a retry may change, 4 by default. 0,
// or less, retries nothing.
func WithRetry(retry int) Option {
	return retryOption(retry)
}

// NewHTTPClient returns an HTTP client for an oras client, such as the Client
// of an auth.Client, that keeps retrying for longer than the one of oras.
//
// ghcr.io, and its token service as well, at times answer 503 for a while, of
// half a minute and more. The retry policy of oras retries a request answered
// with a 5xx, a 408 or a 429, or that failed with a timeout, a connection reset
// or an unexpected EOF, and the request for a token goes through it too, but
// it gives up after 5 retries that wait about 7 seconds in all. Here the first
// retry waits 5 seconds, or what WithRetryWait sets, and each one after twice
// as long, for 4 retries, or what WithRetry sets: 75 seconds in all by
// default. The commands that use it run mostly in CI, where waiting longer
// costs little. A 429 that says how long to wait is waited for as long, up to
// the longest of those waits. What else oras retries, and what it does not, is
// as it is: a request with a body that cannot be sent again is not retried.
//
// Each retry is logged at Warn.
func NewHTTPClient(opts ...Option) *http.Client {
	options := &options{
		retryWait: 5 * time.Second,
		retry:     4,
	}
	for _, opt := range opts {
		opt.apply(options)
	}

	return &http.Client{
		Transport: &retry.Transport{
			Policy: func() retry.Policy {
				return &loggingPolicy{
					GenericPolicy: retry.GenericPolicy{
						Retryable: retry.DefaultPredicate,
						Backoff:   retry.ExponentialBackoff(options.retryWait, 2, 0.1),
						MinWait:   options.retryWait,
						MaxWait:   maxWait(options.retryWait, options.retry),
						MaxRetry:  options.retry,
					},
				}
			},
		},
	}
}

// maxWait is the wait before the last of retry retries: wait, doubled for each
// retry after the first. Where doubling that many times overflows a Duration,
// from 32 retries of 5 seconds on, it is the longest Duration instead. A cap
// that wrapped would be negative for some counts, such as 32, which oras reads
// as no retry, and zero for others, such as 56 and more, which waits not at
// all. No wait stays no wait however many the retries, so that the cap holds
// a 429 that says how long to wait to no wait as well.
func maxWait(wait time.Duration, retry int) time.Duration {
	if wait <= 0 {
		return 0
	}
	// A shift by a negative count panics, hence the max for no retry.
	shift := max(retry-1, 0)
	if shift >= 63 || wait > time.Duration(math.MaxInt64)>>shift {
		return time.Duration(math.MaxInt64)
	}
	return wait << shift
}

// Retries reports whether a request that failed with err, before any answer,
// is one that the client of NewHTTPClient retries: a timeout, a connection
// reset or an unexpected EOF. Its caller has then had the retries already, and
// retrying it again would multiply them.
func Retries(err error) bool {
	if err == nil {
		return false
	}
	// The error that the predicate returns is err itself.
	retries, _ := retry.DefaultPredicate(nil, err)
	return retries
}

// NewClient returns auth.DefaultClient, with its header and its token cache,
// but on NewHTTPClient. It is for a repository read without a credential.
func NewClient(opts ...Option) *auth.Client {
	return &auth.Client{
		Client: NewHTTPClient(opts...),
		Header: auth.DefaultClient.Header.Clone(),
		Cache:  auth.DefaultCache,
	}
}

// loggingPolicy is GenericPolicy, but logs each retry it asks for, so that the
// log of a command says what it went through.
type loggingPolicy struct {
	retry.GenericPolicy
}

func (p *loggingPolicy) Retry(attempt int, resp *http.Response, err error) (time.Duration, error) {
	// retry.Transport asks the policy first, and only then finds that it
	// cannot send again a body it cannot rewind, such as the layer that push
	// and cp stream, and returns the answer as it is. Saying no retry here
	// changes nothing but the log, which would otherwise tell of a retry that
	// is not made. http.NoBody is no body to rewind.
	if resp != nil && resp.Request != nil && resp.Request.Body != nil && resp.Request.Body != http.NoBody && resp.Request.GetBody == nil {
		return -1, nil
	}

	wait, perr := p.GenericPolicy.Retry(attempt, resp, err)
	if perr != nil || wait < 0 {
		return wait, perr
	}

	attrs := []any{slog.Int("retry", attempt+1), slog.Duration("wait", wait)}
	if resp != nil {
		attrs = append(attrs, slog.Int("status", resp.StatusCode))
		if resp.Request != nil && resp.Request.URL != nil {
			// The query is left out: a redirect to the storage behind the
			// registry carries a signature that grants access for a while.
			attrs = append(attrs, slog.String("url", (&url.URL{Scheme: resp.Request.URL.Scheme, Host: resp.Request.URL.Host, Path: resp.Request.URL.Path}).String()))
		}
	}
	if err != nil {
		attrs = append(attrs, slog.String("err", err.Error()))
	}
	slog.Warn("Retry a request to the registry", attrs...)

	return wait, nil
}
