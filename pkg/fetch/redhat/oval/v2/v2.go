package v2

import (
	"compress/bzip2"
	"encoding/json/v2"
	"encoding/xml"
	"io"
	"log/slog"
	"net/http"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"

	ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const feedURL = "https://security.access.redhat.com/data/oval/v2/feed.json"

type options struct {
	feedURL string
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
		feedURL: feedURL,
		dir:     filepath.Join(util.CacheDir(), "fetch", "redhat", "oval", "v2"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch RedHat OVAL")
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(options.feedURL)
	if err != nil {
		return errors.Wrap(err, "fetch feed")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var f feed
	if err := json.UnmarshalRead(resp.Body, &f); err != nil {
		return errors.Wrap(err, "decode json")
	}

	var urls []string
	for _, e := range f.Feed.Entry {
		urls = append(urls, e.Content.Src)
	}

	for _, u := range urls {
		d, file := path.Split(u)
		name := strings.TrimSuffix(file, ".oval.xml.bz2")
		v := strings.TrimPrefix(path.Base(path.Clean(d)), "RHEL")

		slog.Info("Fetch RedHat OVAL", slog.String("version", v), slog.String("name", name))
		r, err := func() (*root, error) {
			resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(u)
			if err != nil {
				return nil, errors.Wrap(err, "fetch advisory")
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				_, _ = io.Copy(io.Discard, resp.Body)
				return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
			}

			var root root
			if err := xml.NewDecoder(bzip2.NewReader(resp.Body)).Decode(&root); err != nil {
				return nil, errors.Wrap(err, "decode xml")
			}

			return &root, nil
		}()
		if err != nil {
			return errors.Wrap(err, "fetch")
		}

		dir, err := utilfilepath.Join(options.dir, v, name)
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := ovalTypes.Write(dir, *r); err != nil {
			return errors.Wrapf(err, "write %s", dir)
		}
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
