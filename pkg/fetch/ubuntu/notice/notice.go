package notice

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://ubuntu.com/security/notices.json?limit=%d&offset=%d&order=oldest&show_hidden=true"

type options struct {
	baseURL     string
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
		baseURL:     baseURL,
		dir:         filepath.Join(util.CacheDir(), "fetch", "ubuntu", "notice"),
		retry:       10,
		concurrency: 10,
		wait:        1 * time.Second,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Ubuntu Notices")
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))

	header := make(http.Header)
	header.Set("Accept", "application/json")

	req, err := utilhttp.NewRequest(http.MethodGet, fmt.Sprintf(options.baseURL, 1, 0), utilhttp.WithRequestHeader(header))
	if err != nil {
		return errors.Wrap(err, "new request")
	}

	resp, err := client.Do(req)
	if err != nil {
		return errors.Wrap(err, "fetch notices")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var r response
	if err := json.UnmarshalRead(resp.Body, &r); err != nil {
		return errors.Wrap(err, "decode json")
	}

	var reqs []*retryablehttp.Request
	for i := 0; i < r.TotalResults; i += 20 {
		req, err := utilhttp.NewRequest(http.MethodGet, fmt.Sprintf(options.baseURL, 20, i), utilhttp.WithRequestHeader(header))
		if err != nil {
			return errors.Wrap(err, "new request")
		}
		reqs = append(reqs, req)
	}

	if err := client.PipelineDo(reqs, options.concurrency, options.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		var r response
		if err := json.UnmarshalRead(resp.Body, &r); err != nil {
			return errors.Wrap(err, "decode json")
		}

		for _, n := range r.Notices {
			switch {
			case strings.HasPrefix(n.ID, "USN"), strings.HasPrefix(n.ID, "LSN"), strings.HasPrefix(n.ID, "SSN"):
				splitted, err := util.Split(n.ID, "-", "-")
				if err != nil {
					return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "(USN|LSN|SSN)-\\d{1,5}-\\d{1,2}", n.ID)
				}

				p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), splitted[0], splitted[1], fmt.Sprintf("%s.json", n.ID))
				if err != nil {
					return errors.Wrap(err, "join")
				}

				if err := util.Write(p, n); err != nil {
					return errors.Wrapf(err, "write %s", p)
				}
			default:
				splitted, err := util.Split(n.ID, "-")
				if err != nil {
					return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "\\d{1,5}-\\d{1,2}", n.ID)
				}

				p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "UNKNWON", splitted[0], fmt.Sprintf("%s.json", n.ID))
				if err != nil {
					return errors.Wrap(err, "join")
				}

				if err := util.Write(p, n); err != nil {
					return errors.Wrapf(err, "write %s", p)
				}
			}
		}

		return nil
	}); err != nil {
		return errors.Wrap(err, "pipeline do")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
