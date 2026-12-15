package products

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/pkg/errors"
	"gopkg.in/yaml.v3"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURL = "https://github.com/endoflife-date/endoflife.date/archive/refs/heads/master.tar.gz"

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "endoflife-date", "products"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch endoflife.date products")

	re, err := regexp.Compile(`(?s)^---\n(.*?)\n---`)
	if err != nil {
		return errors.Wrap(err, "compile regexp")
	}

	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(options.dataURL)
	if err != nil {
		return errors.Wrap(err, "fetch")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	gr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return errors.Wrap(err, "create gzip reader")
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.Wrap(err, "next tar reader")
		}

		if hdr.FileInfo().IsDir() || filepath.Base(filepath.Dir(hdr.Name)) != "products" || filepath.Ext(hdr.Name) != ".md" {
			continue
		}

		bs, err := io.ReadAll(tr)
		if err != nil {
			return errors.Wrap(err, "read all")
		}

		ymlhdr := re.Find(bs)
		if ymlhdr == nil {
			return errors.Errorf("unexpected format. expected: %q, actual: %q", "---\n<yaml>\n---", string(bs))
		}

		var product Product
		if err := yaml.Unmarshal(ymlhdr, &product); err != nil {
			return errors.Wrap(err, "unmarshal yaml")
		}

		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), product.Category, fmt.Sprintf("%s.json", strings.TrimSuffix(filepath.Base(hdr.Name), ".md")))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, product); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
