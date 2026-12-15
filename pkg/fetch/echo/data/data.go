package data

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURL = "https://advisory.echohq.com/data.json"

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "echo", "data"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Echo Data")
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(options.dataURL)
	if err != nil {
		return errors.Wrap(err, "fetch advisory")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var as advisories
	if err := json.UnmarshalRead(resp.Body, &as); err != nil {
		return errors.Wrap(err, "decode json")
	}

	for name, vm := range as {
		if name == "" {
			continue
		}
		p := Package{Name: name}
		for id, v := range vm {
			p.Vulnerabilities = append(p.Vulnerabilities, Vulnerability{
				ID:           id,
				FixedVersion: v.FixedVersion,
			})
		}
		// The advisories arrive as a map, so the order they are ranged in is
		// not stable. Sort before writing: without it the same input produces a
		// different file on every run.
		slices.SortFunc(p.Vulnerabilities, func(a, b Vulnerability) int { return cmp.Compare(a.ID, b.ID) })

		dst, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), p.Name[:1], fmt.Sprintf("%s.json", p.Name))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(dst, p); err != nil {
			return errors.Wrapf(err, "write %s", dst)
		}
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
