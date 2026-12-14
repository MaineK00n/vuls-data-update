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

// WithRetry sets the number of retries of a request to the registry, or its
// token service, that failed before an answer or was answered with an error a
// retry may change, 4 by default. 0, or less, retries nothing.
func WithRetry(retry int) Option {
	return retryOption(retry)
}

// NewHTTPClient returns an HTTP client for an oras client, such as the Client
// of an auth.Client, that keeps retrying for longer than the one of oras, and
// retries every request that fails before an answer.
//
// ghcr.io, and its token service as well, at times answer 503 for a while, of
// half a minute and more. The retry policy of oras retries a request answered
// with a 5xx, a 408 or a 429, and the request for a token goes through it too,
// but it gives up after 5 retries that wait about 7 seconds in all. Here the
// first retry waits 5 seconds, or what WithRetryWait sets, and each one after
// twice as long, for 4 retries, or what WithRetry sets: 75 seconds in all by
// default. The commands that use it run mostly in CI, where waiting longer
// costs little. A 429 that says how long to wait is waited for as long, up to
// the longest of those waits.
//
// A request that fails before an answer is retried whatever the failure (see
// retryable), so the caller of a request that fails has had its retries. What
// the client cannot retry is a body that breaks off after the answer, which
// the caller reads, and a request whose body cannot be sent again.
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
		Transport: &transport{
			retryWait: options.retryWait,
			retry:     options.retry,
		},
	}
}

// retryable is the retry predicate of the client. An answer is retried as oras
// retries it: a 5xx, a 408 or a 429. A request that fails before an answer is
// retried whatever the failure, where oras retries only a timeout, a
// connection reset and an unexpected EOF: not an EOF, which a server that
// closes the connection before it answers leaves, nor an HTTP/2 stream error.
// What the caller canceled is not retried either way (see loggingPolicy).
//
// The cost is that a failure a retry does not fix, such as a refused
// connection, a name that does not resolve or a certificate that is not
// trusted, takes all the retries, 75 seconds by default, before it is
// returned. The commands that use the client run mostly in CI against
// ghcr.io, where such a failure is rare and a transient one is not.
func retryable(resp *http.Response, err error) (bool, error) {
	if err != nil {
		return true, nil
	}
	return retry.DefaultPredicate(resp, nil)
}

// transport is retry.Transport with the policy of the client, but sends a
// request whose body cannot be sent again straight.
type transport struct {
	retryWait time.Duration
	retry     int
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	// retry.Transport asks its policy first, and only then finds that it
	// cannot send again a body it cannot get again, such as the layer that
	// push and cp stream, and returns what it got. Such a request is sent
	// straight, which is the same but for the log: the policy would log a
	// retry that is not made.
	if !rewindable(req) {
		return http.DefaultTransport.RoundTrip(req)
	}

	return (&retry.Transport{
		Policy: func() retry.Policy {
			return t.policy(req)
		},
	}).RoundTrip(req)
}

// policy returns the retry policy of req. It is one of req, so that it can log
// the URL of a request that failed before an answer, and see whether the
// caller canceled it.
func (t *transport) policy(req *http.Request) retry.Policy {
	return &loggingPolicy{
		Retryable: retryable,
		Backoff:   retry.ExponentialBackoff(t.retryWait, 2, 0.1),
		MinWait:   t.retryWait,
		MaxWait:   maxWait(t.retryWait, t.retry),
		MaxRetry:  t.retry,
		req:       req,
	}
}

// rewindable reports whether retry.Transport sends req again: it has no body,
// or one it can get again. It is the very check of retry.Transport, to which
// http.NoBody is a body as any other. A body that fails to be got again is the
// one case left in which a retry is logged and not made.
func rewindable(req *http.Request) bool {
	return req.Body == nil || req.GetBody != nil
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

// NewClient returns auth.DefaultClient, with its header and its token cache,
// but on NewHTTPClient. It is for a repository read without a credential.
func NewClient(opts ...Option) *auth.Client {
	return &auth.Client{
		Client: NewHTTPClient(opts...),
		Header: auth.DefaultClient.Header.Clone(),
		Cache:  auth.DefaultCache,
	}
}

// loggingPolicy is GenericPolicy for req, but does not retry what the caller
// of req canceled, or let run past its deadline, and logs each retry it asks
// for, so that the log of a command says what it went through.
type loggingPolicy struct {
	retry.GenericPolicy

	req *http.Request
}

func (p *loggingPolicy) Retry(attempt int, resp *http.Response, err error) (time.Duration, error) {
	if p.req.Context().Err() != nil {
		return -1, nil
	}

	wait, perr := p.GenericPolicy.Retry(attempt, resp, err)
	if perr != nil || wait < 0 {
		return wait, perr
	}

	// The query is left out: a redirect to the storage behind the registry
	// carries a signature that grants access for a while.
	attrs := []any{slog.Int("retry", attempt+1), slog.Duration("wait", wait), slog.String("url", (&url.URL{Scheme: p.req.URL.Scheme, Host: p.req.URL.Host, Path: p.req.URL.Path}).String())}
	if resp != nil {
		attrs = append(attrs, slog.Int("status", resp.StatusCode))
	}
	if err != nil {
		attrs = append(attrs, slog.String("err", err.Error()))
	}
	slog.Warn("Retry a request to the registry", attrs...)

	return wait, nil
}
