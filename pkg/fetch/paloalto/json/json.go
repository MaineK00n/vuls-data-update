package json

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURLFormat = "https://security.paloaltonetworks.com/json/%s"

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

func Fetch(ids []string, opts ...Option) error {
	options := &options{
		dataURL:     dataURLFormat,
		dir:         filepath.Join(util.CacheDir(), "fetch", "paloalto", "json"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Palo Alto Networks Security Advisories (JSON)")

	us := make([]string, 0, len(ids))
	for _, id := range ids {
		us = append(us, fmt.Sprintf(options.dataURL, id))
	}

	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))
	if err := client.PipelineGet(us, options.concurrency, options.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		switch resp.StatusCode {
		case http.StatusOK:
			var v CVE
			if err := json.UnmarshalRead(resp.Body, &v); err != nil {
				return errors.Wrap(err, "decode json")
			}

			switch {
			case strings.HasPrefix(v.CVEMetadata.CVEID, "PAN-SA-"):
				splitted, err := util.Split(strings.TrimPrefix(v.CVEMetadata.CVEID, "PAN-SA-"), "-")
				if err != nil {
					return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "PAN-SA-yyyy-\\d{4,}", v.CVEMetadata.CVEID)
				}
				if _, err := time.Parse("2006", splitted[0]); err != nil {
					return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "PAN-SA-yyyy-\\d{4,}", v.CVEMetadata.CVEID)
				}

				p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), splitted[0], fmt.Sprintf("%s.json", v.CVEMetadata.CVEID))
				if err != nil {
					return errors.Wrap(err, "join")
				}

				if err := util.Write(p, v); err != nil {
					return errors.Wrapf(err, "write %s", p)
				}
			case strings.HasPrefix(v.CVEMetadata.CVEID, "CVE-"):
				splitted, err := util.Split(strings.TrimPrefix(v.CVEMetadata.CVEID, "CVE-"), "-")
				if err != nil {
					return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", v.CVEMetadata.CVEID)
				}
				if _, err := time.Parse("2006", splitted[0]); err != nil {
					return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", v.CVEMetadata.CVEID)
				}

				p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), splitted[0], fmt.Sprintf("%s.json", v.CVEMetadata.CVEID))
				if err != nil {
					return errors.Wrap(err, "join")
				}

				if err := util.Write(p, v); err != nil {
					return errors.Wrapf(err, "write %s", p)
				}
			default:
				return errors.Errorf("unexpected ID prefix. expected: %q, actual: %q", []string{"PAN-SA-", "CVE-"}, v.CVEMetadata.CVEID)
			}

			return nil
		default:
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d for advisory %q", resp.StatusCode, path.Base(resp.Request.URL.Path))
		}
	}); err != nil {
		return errors.Wrap(err, "pipeline get")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
