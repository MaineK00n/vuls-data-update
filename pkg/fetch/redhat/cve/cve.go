package cve

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"
	"golang.org/x/sync/errgroup"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const (
	dataURLFormat  = "https://access.redhat.com/hydra/rest/securitydata/cve.json?page=%d&after=%s&before=%s&per_page=%d"
	defaultPerPage = 1000

	// maxQuotedBody is how many bytes, at most, of a body that is not a CVE
	// are quoted in the warning and the error about it.
	maxQuotedBody = 512
)

type options struct {
	dir         string
	retry       int
	concurrency int
	wait        time.Duration

	// perPage and httpClient are only ever set by the options in
	// export_test.go and are therefore absent from the production build.
	perPage    int
	httpClient *http.Client
}

type Option interface {
	apply(*options)
}

type dirOption string

func (d dirOption) apply(opts *options) {
	opts.dir = string(d)
}

func WithDir(dir string) Option {
	return dirOption(dir)
}

type retryOption int

func (r retryOption) apply(opts *options) {
	opts.retry = int(r)
}

func WithRetry(retry int) Option {
	return retryOption(retry)
}

type concurrencyOption int

func (c concurrencyOption) apply(opts *options) {
	opts.concurrency = int(c)
}

func WithConcurrency(concurrency int) Option {
	return concurrencyOption(concurrency)
}

type waitOption time.Duration

func (w waitOption) apply(opts *options) {
	opts.wait = time.Duration(w)
}

func WithWait(wait time.Duration) Option {
	return waitOption(wait)
}

func Fetch(opts ...Option) error {
	options := &options{
		dir:         filepath.Join(util.CacheDir(), "fetch", "redhat", "cve"),
		retry:       20,
		concurrency: 15,
		wait:        1 * time.Second,
		perPage:     defaultPerPage,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch RedHat CVE API")
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))

	slog.Info("Fetch RedHat CVEs", slog.Int("from", 1996), slog.Int("to", time.Now().Year()))
	urls, err := options.list(client)
	if err != nil {
		return errors.Wrap(err, "list cve url")
	}

	// The CVEs are asked for with a client of their own, as checkCVE wants an
	// object where the pages of the list are arrays.
	cveClient := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient), utilhttp.WithClientCheckRetry(checkCVE))

	slog.Info("Fetch RedHat CVEs")
	if err := cveClient.PipelineGet(urls, options.concurrency, options.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		var cve CVE
		if err := json.UnmarshalRead(resp.Body, &cve); err != nil {
			return errors.Wrap(err, "decode json")
		}

		splitted, err := util.Split(cve.Name, "-", "-")
		if err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", cve.Name)
		}
		if _, err := time.Parse("2006", splitted[1]); err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", cve.Name)
		}

		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), splitted[1], fmt.Sprintf("%s.json", cve.Name))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, cve); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}

		return nil
	}); err != nil {
		return errors.Wrap(err, "pipeline get")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

// checkCVE retries what retryablehttp's ErrorPropagatedRetryPolicy retries,
// and a 200 whose body is not a JSON object. Red Hat's API answered 12 of the
// 69,232 CVEs it listed on 2026-12-03 with a JSON string, and the next day
// answered each of them with the CVE, so the CVE is asked for again.
//
// What Red Hat answered is logged as a warning each time, so that it is on
// record even when asking again gets the CVE, and quoted in the error when the
// retries run out. Either way, at most maxQuotedBody bytes of it. The warning
// also carries the headers that say where the answer came from: whether Red
// Hat's edge served it from its cache (X-Rh-Edge-Cache-Status), when it was
// made (Date), its media type, and the edge's request ID, by which Red Hat can
// look it up.
func checkCVE(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if shouldRetry, err := retryablehttp.ErrorPropagatedRetryPolicy(ctx, resp, err); shouldRetry || err != nil {
		return shouldRetry, errors.Wrap(err, "retry policy")
	}
	// A status the policy did not retry above (a 403, say) is left to the
	// continuation, its body unread, so it fails on its status whether or not
	// its body arrives whole. Nor is the body of one the policy retries (a
	// 429, a 503) read anywhere, so the backoff gets its Retry-After.
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}

	// A 200's body is read here, within the retry loop, so that one cut off
	// partway is asked for again too. It is put back for the continuation.
	bs, err := io.ReadAll(resp.Body)
	if err != nil {
		return true, errors.Wrap(err, "read response body")
	}
	if err := resp.Body.Close(); err != nil {
		return true, errors.Wrap(err, "close response body")
	}
	resp.Body = io.NopCloser(bytes.NewReader(bs))

	if b := bytes.TrimSpace(bs); len(b) > 0 && b[0] == '{' {
		return false, nil
	}

	// http.Transport sets the request a response answers, but a RoundTripper
	// of another kind need not.
	var u string
	if resp.Request != nil {
		u = resp.Request.URL.Redacted()
	}
	quoted := bs[:min(len(bs), maxQuotedBody)]
	slog.Warn("Red Hat answered a CVE with a body that is not a JSON object",
		slog.String("url", u),
		slog.String("cache_status", resp.Header.Get("X-Rh-Edge-Cache-Status")),
		slog.String("date", resp.Header.Get("Date")),
		slog.String("content_type", resp.Header.Get("Content-Type")),
		slog.String("request_id", resp.Header.Get("X-Rh-Edge-Request-Id")),
		slog.Int("length", len(bs)),
		slog.String("body", string(quoted)),
	)
	return true, errors.Errorf("unexpected response body. expected: %q, actual: %q (the first %d of %d bytes)", "a JSON object", quoted, len(quoted), len(bs))
}

func (opts options) list(client *utilhttp.Client) ([]string, error) {
	var ys []int
	for y := 1996; y <= time.Now().Year(); y++ {
		ys = append(ys, y)
	}

	yearChan := make(chan int)
	go func() {
		defer close(yearChan)
		for _, y := range ys {
			yearChan <- y
		}
	}()

	bar := progressbar.Default(int64(len(ys)))
	urlsChan := make(chan []string, len(ys))
	g, ctx := errgroup.WithContext(context.Background())
	g.SetLimit(opts.concurrency)
	for y := range yearChan {
		g.Go(func() error {
			defer func() {
				_ = bar.Add(1)
			}()

			var us []string
			for page := 1; ; page++ {
				u := fmt.Sprintf(dataURLFormat, page, time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC).Format("2006-01-02"), time.Date(y+1, 1, 1, 0, 0, 0, 0, time.UTC).Format("2006-01-02"), opts.perPage)
				es, err := func() ([]entry, error) {
					resp, err := client.Get(u)
					if err != nil {
						return nil, errors.Wrapf(err, "fetch %s", u)
					}
					defer resp.Body.Close()

					if resp.StatusCode != http.StatusOK {
						_, _ = io.Copy(io.Discard, resp.Body)
						return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
					}

					var es []entry
					if err := json.UnmarshalRead(resp.Body, &es); err != nil {
						return nil, errors.Wrap(err, "decode json")
					}

					return es, nil
				}()
				if err != nil {
					return errors.Wrapf(err, "list %d %d page", y, page)
				}

				if len(es) == 0 {
					break
				}

				for _, e := range es {
					us = append(us, e.ResourceURL)
				}

				time.Sleep(opts.wait)
			}

			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
				urlsChan <- us
				return nil
			}
		})
	}
	if err := g.Wait(); err != nil {
		return nil, errors.Wrap(err, "err in goroutine")
	}
	close(urlsChan)
	_ = bar.Close()

	var urls []string
	for us := range urlsChan {
		urls = append(urls, us...)
	}

	return urls, nil
}
