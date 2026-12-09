package cve

import (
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

// baseURL lists the CVEs of one status, oldest first. Without cve_status the
// API lists only the active ones. Oldest first, a CVE published while the
// pages are being fetched joins the end of the list rather than pushing every
// later page back by one.
const baseURL = "https://ubuntu.com/security/cves.json?cve_status=%s&limit=%d&offset=%d&sort_by=published&order=ascending&show_hidden=true"

// statuses are the values cve_status takes, every CVE having one of them.
var statuses = []string{"active", "not-in-ubuntu", "rejected"}

// pageSize is the most CVEs the API gives in one page.
const pageSize = 20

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
		dir:         filepath.Join(util.CacheDir(), "fetch", "ubuntu", "cve"),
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

	slog.Info("Fetch Ubuntu CVEs")
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))

	header := make(http.Header)
	header.Set("Accept", "application/json")

	for _, status := range statuses {
		if err := fetchStatus(client, header, options, status); err != nil {
			return errors.Wrapf(err, "fetch %s cves", status)
		}
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

// fetchStatus writes the CVEs of one status. It asks for the pages the total
// held at the start, then for the pages after them until one comes back
// empty, for the CVEs published while it was fetching.
func fetchStatus(client *utilhttp.Client, header http.Header, options *options, status string) error {
	slog.Info("Fetch Ubuntu CVEs", slog.String("status", status))

	r, err := get(client, header, options.baseURL, status, 1, 0)
	if err != nil {
		return errors.Wrap(err, "get total")
	}

	var reqs []*retryablehttp.Request
	for i := 0; i < r.TotalResults; i += pageSize {
		req, err := utilhttp.NewRequest(http.MethodGet, fmt.Sprintf(options.baseURL, status, pageSize, i), utilhttp.WithRequestHeader(header))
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

		return write(options.dir, r.Cves)
	}); err != nil {
		return errors.Wrap(err, "pipeline do")
	}

	for offset := len(reqs) * pageSize; ; offset += pageSize {
		r, err := get(client, header, options.baseURL, status, pageSize, offset)
		if err != nil {
			return errors.Wrapf(err, "get offset %d", offset)
		}
		if len(r.Cves) == 0 {
			return nil
		}
		if err := write(options.dir, r.Cves); err != nil {
			return errors.Wrapf(err, "write offset %d", offset)
		}
	}
}

func get(client *utilhttp.Client, header http.Header, baseURL, status string, limit, offset int) (response, error) {
	req, err := utilhttp.NewRequest(http.MethodGet, fmt.Sprintf(baseURL, status, limit, offset), utilhttp.WithRequestHeader(header))
	if err != nil {
		return response{}, errors.Wrap(err, "new request")
	}

	resp, err := client.Do(req)
	if err != nil {
		return response{}, errors.Wrap(err, "fetch cves")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return response{}, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var r response
	if err := json.UnmarshalRead(resp.Body, &r); err != nil {
		return response{}, errors.Wrap(err, "decode json")
	}

	return r, nil
}

func write(dir string, cves []CVE) error {
	for _, c := range cves {
		splitted, err := util.Split(c.ID, "-", "-")
		if err != nil {
			return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "(cve-|CVE-)\\d{4}-\\d{4,7}", c.ID)
		}

		p, err := utilfilepath.Join(dir, splitted[1], fmt.Sprintf("%s.json", c.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, c); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
	}
	return nil
}
