package csaf

import (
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

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURL = "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json"

type options struct {
	dataURL     string
	dir         string
	retry       int
	concurrency int
	wait        time.Duration

	// httpClient is only ever set by WithHTTPClient, which lives in
	// export_test.go and is therefore absent from the production build.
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
		dataURL:     dataURL,
		dir:         filepath.Join(util.CacheDir(), "fetch", "siemens", "csaf"),
		retry:       3,
		concurrency: 1,
		wait:        3 * time.Second,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Siemens Security Advisories (CSAF)")
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient), utilhttp.WithClientCheckRetry(checkRetry))
	us, err := options.fetchFeed(client)
	if err != nil {
		return errors.Wrap(err, "fetch feed")
	}
	if err := options.fetchCSAF(client, us); err != nil {
		return errors.Wrap(err, "fetch csaf")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

func (opts options) fetchFeed(client *utilhttp.Client) ([]string, error) {
	resp, err := client.Get(opts.dataURL)
	if err != nil {
		return nil, errors.Wrap(err, "fetch feed")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var feed feed
	if err := json.UnmarshalRead(resp.Body, &feed); err != nil {
		return nil, errors.Wrap(err, "decode json")
	}

	var urls []string
	for _, entry := range feed.Feed.Entry {
		urls = append(urls, entry.Content.Src)
	}

	return urls, nil
}

func (opts options) fetchCSAF(client *utilhttp.Client, urls []string) error {
	if err := client.PipelineGet(urls, opts.concurrency, opts.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		var csaf CSAF
		if err := json.UnmarshalRead(resp.Body, &csaf); err != nil {
			return errors.Wrap(err, "decode json")
		}

		t, err := time.Parse("2006-01-02T15:04:05Z", csaf.Document.Tracking.InitialReleaseDate)
		if err != nil {
			return errors.Wrapf(err, "unexpected published format. expected: %q, actual: %q", "2006-01-02T15:04:05Z", csaf.Document.Tracking.InitialReleaseDate)
		}

		p, err := utilfilepath.Join(filepath.Join(opts.dir, "raw"), fmt.Sprintf("%d", t.Year()), fmt.Sprintf("%s.json", csaf.Document.Tracking.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, csaf); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}

		return nil
	}); err != nil {
		return errors.Wrap(err, "pipeline get")
	}

	return nil
}

func checkRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if shouldRetry, err := retryablehttp.ErrorPropagatedRetryPolicy(ctx, resp, err); shouldRetry {
		return shouldRetry, errors.Wrap(err, "retry policy")
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return false, nil
	case http.StatusForbidden:
		return true, errors.Errorf("unexpected HTTP status %s", resp.Status)
	default:
		return false, errors.Errorf("unexpected HTTP status %s", resp.Status)
	}
}
