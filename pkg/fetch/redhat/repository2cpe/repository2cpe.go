package repository2cpe

import (
	"encoding/json/v2"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const (
	repositoryToCPEURL = "https://security.access.redhat.com/data/meta/v1/repository-to-cpe.json"
)

type options struct {
	repositoryToCPEURL string
	dir                string
	retry              int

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
		repositoryToCPEURL: repositoryToCPEURL,
		dir:                filepath.Join(util.CacheDir(), "fetch", "redhat", "repository-to-cpe"),
		retry:              3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Redhat Repository to CPE")
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(options.repositoryToCPEURL)
	if err != nil {
		return errors.Wrap(err, "fetch repository to cpe")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var repo2cpe RepositoryToCPE
	if err := json.UnmarshalRead(resp.Body, &repo2cpe); err != nil {
		return errors.Wrap(err, "decode json")
	}

	if err := util.Write(filepath.Join(options.dir, "raw", "repository-to-cpe.json"), repo2cpe); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "raw", "repository-to-cpe.json"))
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
