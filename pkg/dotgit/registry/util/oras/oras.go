// Package oras holds what the dotgit commands share to talk to an OCI registry,
// such as ghcr.io, through oras.
package oras

import (
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"
)

// retryMax is the number of retries of a request that the registry, or its
// token service, answered with an error a retry may change.
const retryMax = 6

type options struct {
	retryWait time.Duration
}

type Option interface {
	apply(*options)
}

type retryWaitOption time.Duration

func (w retryWaitOption) apply(opts *options) {
	opts.retryWait = time.Duration(w)
}

// WithRetryWait sets the wait before the first retry, a second by default. Each
// retry after waits twice as long as the one before.
func WithRetryWait(wait time.Duration) Option {
	return retryWaitOption(wait)
}

// NewHTTPClient returns an HTTP client for an oras client, such as the Client
// of an auth.Client, that keeps retrying for longer than the one of oras.
//
// ghcr.io, and its token service as well, at times answer 503 for a while. The
// retry policy of oras retries a request answered with a 5xx, a 408 or a 429,
// or that timed out, and the request for a token goes through it too, but it
// gives up after 5 retries that wait about 7 seconds in all, which such a while
// can outlast. Here the first retry waits a second, or what WithRetryWait sets,
// and each one after twice as long, up to retryMax: about a minute in all for a
// second. A 429 that says how long to wait is waited for as long, up to the
// longest of those waits. What else oras retries, and what it does not, is as
// it is: a request with a body that cannot be sent again is not retried.
//
// Each retry is logged at Warn.
func NewHTTPClient(opts ...Option) *http.Client {
	options := &options{
		retryWait: time.Second,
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
						MaxWait:   options.retryWait << (retryMax - 1),
						MaxRetry:  retryMax,
					},
				}
			},
		},
	}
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
