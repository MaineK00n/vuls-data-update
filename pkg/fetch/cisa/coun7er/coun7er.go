package coun7er

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURL = "https://github.com/cisagov/playbook-ng/raw/refs/heads/main/shared/data/datasets/coun7er/latest.json"

type options struct {
	dataURL string
	dir     string
	retry   int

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

func Fetch(opts ...Option) error {
	options := &options{
		dataURL: dataURL,
		dir:     filepath.Join(util.CacheDir(), "fetch", "cisa", "coun7er"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch CISA COUN7ER")
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(options.dataURL)
	if err != nil {
		return errors.Wrap(err, "fetch cisa coun7er data")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var doc doc
	if err := json.UnmarshalRead(resp.Body, &doc); err != nil {
		return errors.Wrap(err, "decode json")
	}

	for _, item := range doc.Items {
		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "items", fmt.Sprintf("%s.json", item.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, item); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
	}
	for _, template := range doc.Templates {
		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "templates", fmt.Sprintf("%s.json", template.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, template); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
