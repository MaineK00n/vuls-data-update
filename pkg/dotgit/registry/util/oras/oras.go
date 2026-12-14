// Package oras holds what the dotgit commands share to talk to an OCI registry,
// such as ghcr.io, through oras.
package oras

import (
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"time"

	"github.com/pkg/errors"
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
		Transport: &transport{
			policy: func() retry.Policy {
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

// transport is retry.Transport with policy, but marks the error of a request
// that it retried and gave up on, so that Retried can tell it, whatever wraps
// it on the way to the caller, from an error that only looks the same.
type transport struct {
	policy func() retry.Policy
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	// How many times the request is sent is counted, not worked out, as
	// retry.Transport does not retry all that its policy asks it to: not a
	// body it cannot get again, for one.
	sent := 0
	resp, err := (&retry.Transport{
		Base: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			sent++
			return http.DefaultTransport.RoundTrip(r)
		}),
		Policy: t.policy,
	}).RoundTrip(req)
	if err != nil && sent > 1 {
		// The last answer may as well be a failure that is not retried. The
		// error that the predicate returns is err itself.
		if retried, _ := retry.DefaultPredicate(nil, err); retried {
			return nil, &retriedError{err: err}
		}
	}
	return resp, err
}

// roundTripperFunc is a function as an http.RoundTripper.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// rewindable reports whether retry.Transport sends req again: it has no body,
// or one it can get again. It is the very check of retry.Transport, to which
// http.NoBody is a body as any other, so that the log does not tell of a retry
// that is not made.
func rewindable(req *http.Request) bool {
	return req.Body == nil || req.GetBody != nil
}

// retriedError is the error of a request that the client retried and gave up
// on. It reads as the error it holds, and is a timeout if that one is, as
// url.Error asks the error it wraps.
type retriedError struct {
	err error
}

func (e *retriedError) Error() string {
	return e.err.Error()
}

func (e *retriedError) Unwrap() error {
	return e.err
}

func (e *retriedError) Timeout() bool {
	t, ok := e.err.(interface{ Timeout() bool })
	return ok && t.Timeout()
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

// Retried reports whether err is, or wraps, the error of a request that the
// client of NewHTTPClient retried and gave up on: one that it sent more than
// once, and that failed in the end, before any answer, with a timeout, a
// connection reset or an unexpected EOF. Its caller has then had the retries
// already, and retrying it again would multiply them.
//
// It goes by a mark that the client leaves on such an error, not by the kind
// of the error: oras wraps the error of a request for a token, which hides a
// timeout from the predicate of oras, and an unexpected EOF may as well come
// from decoding an answer, which the client does not retry.
func Retried(err error) bool {
	var e *retriedError
	return errors.As(err, &e)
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
	// is not made. A body that fails to be got again is the one case left in
	// which it does.
	if resp != nil && resp.Request != nil && !rewindable(resp.Request) {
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
