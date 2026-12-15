package cvrf

import (
	"bufio"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"time"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://repo.openeuler.org/security/data/"

// missingFiles lists the files that upstream's index.txt names but that are
// answered 404 Not Found. Each is skipped. It is a stopgap until upstream
// publishes the file or drops it from the index. A listed file that is served
// fails the fetch, so its entry is removed rather than left behind. A file the
// index drops is not checked, since the index has not named these on every
// run; its entry is removed by hand.
//
// A response is looked up by the URL index.txt names, from before any
// redirect, so that a redirect changes nothing about which files are skipped.
//
// hotpatch_cvrf/index.txt has named these two since 2026-12-04, but neither is
// in the listing of hotpatch_cvrf/2025/, last changed on 2026-11-28. Every
// fetch since then but one has stopped at their 404.
var missingFiles = map[string]struct{}{
	"https://repo.openeuler.org/security/data/hotpatch_cvrf/2025/cvrf-openEuler-HotPatchSA-2025-1012.xml": {},
	"https://repo.openeuler.org/security/data/hotpatch_cvrf/2025/cvrf-openEuler-HotPatchSA-2025-1013.xml": {},
}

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
		dir:         filepath.Join(util.CacheDir(), "fetch", "openeuler", "cvrf"),
		retry:       5,
		concurrency: 20,
		wait:        1 * time.Second,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	// repo.openeuler.org now and then cuts a response off partway through its
	// body, with an HTTP/2 stream error, a GOAWAY or a connection reset. Every
	// body here is a list or one of the advisories, small enough to be read whole
	// first, which has such a cut retried like a request that got no response.
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(utilhttp.BufferBody(options.httpClient)))
	for _, kind := range []string{"cvrf", "hotpatch_cvrf"} {
		slog.Info("Fetch openEuler Security Advisories (CVRF)", slog.String("kind", kind))
		is, err := options.fetchCVRFIndex(client, kind)
		if err != nil {
			return errors.Wrapf(err, "fetch %s index", kind)
		}
		if err := options.fetchCVRF(client, kind, is); err != nil {
			return errors.Wrapf(err, "fetch %s", kind)
		}
	}

	// Each kind writes a section of its own, named by the IDs of its
	// advisories: SA from cvrf and HotPatchSA from hotpatch_cvrf. Either can
	// come to nothing while the other fills the tree, as when its index names
	// nothing, or nothing but files of missingFiles.
	if err := util.EnsureWritten(options.dir, util.WithRequire(filepath.Join("raw", "SA"), filepath.Join("raw", "HotPatchSA"))); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

func (o options) fetchCVRFIndex(client *utilhttp.Client, kind string) ([]string, error) {
	u, err := url.JoinPath(o.baseURL, kind, "index.txt")
	if err != nil {
		return nil, errors.Wrap(err, "url join")
	}

	resp, err := client.Get(u)
	if err != nil {
		return nil, errors.Wrapf(err, "fetch %s", u)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var ls []string
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		ls = append(ls, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.Wrap(err, "scanner encounter error")
	}

	return ls, nil
}

func (o options) fetchCVRF(client *utilhttp.Client, kind string, is []string) error {
	us := make([]string, 0, len(is))
	for _, i := range is {
		u, err := url.JoinPath(o.baseURL, kind, i)
		if err != nil {
			return errors.Wrap(err, "url join")
		}
		us = append(us, u)
	}

	if err := client.PipelineGet(us, o.concurrency, o.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		u := originalURL(resp).String()
		if _, ok := missingFiles[u]; ok {
			switch resp.StatusCode {
			case http.StatusNotFound:
				// The skip goes by the status alone. The body is drained only
				// so that the connection can be reused, and a drain that fails
				// costs no more than that.
				_, _ = io.Copy(io.Discard, resp.Body)
				slog.Warn("not found", slog.String("url", u))
				return nil
			case http.StatusOK:
				_, _ = io.Copy(io.Discard, resp.Body)
				return errors.Errorf("%s is served now; remove it from missingFiles", u)
			}
		}

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		var cvrf CVRF
		if err := xml.NewDecoder(resp.Body).Decode(&cvrf); err != nil {
			return errors.Wrap(err, "decode xml")
		}

		splitted, err := util.Split(cvrf.DocumentTracking.Identification.ID, "-", "-", "-")
		if err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "openEuler-(SA|HotPatchSA)-yyyy-\\d+", cvrf.DocumentTracking.Identification.ID)
		}

		p, err := utilfilepath.Join(filepath.Join(o.dir, "raw"), splitted[1], splitted[2], fmt.Sprintf("%s.json", cvrf.DocumentTracking.Identification.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, cvrf); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}

		return nil
	}); err != nil {
		return errors.Wrap(err, "pipeline get")
	}

	return nil
}

// originalURL returns the URL the request chain started from, walking back
// through redirects.
func originalURL(resp *http.Response) *url.URL {
	req := resp.Request
	for req.Response != nil && req.Response.Request != nil {
		req = req.Response.Request
	}
	return req.URL
}
