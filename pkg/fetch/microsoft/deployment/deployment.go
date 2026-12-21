package deployment

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURL = "https://api.msrc.microsoft.com/sug/v2.0/sugodata/v2.0/en-US/deployment?$skip=0"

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "microsoft", "deployment"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Microsoft Deployment")

	bar := progressbar.Default(-1)
	u := options.dataURL
	for u != "" {
		r, err := func() (*response, error) {
			resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(u)
			if err != nil {
				return nil, errors.Wrap(err, "fetch deployment")
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				_, _ = io.Copy(io.Discard, resp.Body)
				return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
			}

			var r response
			if err := json.UnmarshalRead(resp.Body, &r); err != nil {
				return nil, errors.Wrap(err, "decode json")
			}

			return &r, nil
		}()
		if err != nil {
			return errors.Wrap(err, "fetch")
		}

		for _, v := range r.Value {
			splitted, err := util.Split(v.ID, "-", "-", "-", "-")
			if err != nil {
				return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "00000000-0000-0000-0000-000000000000", v.ID)
			}
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), splitted[0], splitted[1], splitted[2], splitted[3], fmt.Sprintf("%s.json", v.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, v); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}

			_ = bar.Add(1)
		}

		u = r.OdataNextLink
	}
	_ = bar.Close()

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
