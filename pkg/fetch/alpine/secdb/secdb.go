package secdb

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://secdb.alpinelinux.org/"

type options struct {
	baseURL string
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
		baseURL: baseURL,
		dir:     filepath.Join(util.CacheDir(), "fetch", "alpine", "secdb"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	releases, err := options.walkIndexOf()
	if err != nil {
		return errors.Wrap(err, "walk index of")
	}

	for _, r := range releases {
		slog.Info("Fetch Alpine Linux", slog.String("release", r))
		files, err := options.walkDistroVersion(r)
		if err != nil {
			return errors.Wrapf(err, "walk alpine linux %s", r)
		}

		for _, f := range files {
			u, err := url.JoinPath(options.baseURL, r, f)
			if err != nil {
				return errors.Wrap(err, "join url path")
			}

			a, err := func() (*Advisory, error) {
				resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(u)
				if err != nil {
					return nil, errors.Wrapf(err, "fetch alpine linux %s %s", r, f)
				}
				defer resp.Body.Close()

				if resp.StatusCode != http.StatusOK {
					_, _ = io.Copy(io.Discard, resp.Body)
					return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
				}

				var a Advisory
				if err := json.UnmarshalRead(resp.Body, &a); err != nil {
					return nil, errors.Wrap(err, "decode json")
				}

				return &a, nil
			}()
			if err != nil {
				return errors.Wrapf(err, "fetch alpine linux %s %s", r, f)
			}

			for _, p := range a.Packages {
				dst, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), strings.TrimPrefix(r, "v"), a.Reponame, fmt.Sprintf("%s.json", p.Pkg.Name))
				if err != nil {
					return errors.Wrap(err, "join")
				}

				if err := util.Write(dst, Advisory{
					Apkurl:        a.Apkurl,
					Archs:         a.Archs,
					Reponame:      a.Reponame,
					Urlprefix:     a.Urlprefix,
					Distroversion: a.Distroversion,
					Packages:      []Package{p},
				}); err != nil {
					return errors.Wrapf(err, "write %s", dst)
				}
			}
		}
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

func (opts options) walkIndexOf() ([]string, error) {
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(opts.retry), utilhttp.WithClientHTTPClient(opts.httpClient)).Get(opts.baseURL)
	if err != nil {
		return nil, errors.Wrap(err, "fetch index of")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	d, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		return nil, errors.Wrap(err, "parse as html")
	}

	var releases []string
	d.Find("a").Each(func(_ int, selection *goquery.Selection) {
		txt := selection.Text()
		if !strings.HasPrefix(txt, "v") && !strings.HasPrefix(txt, "edge") {
			return
		}
		releases = append(releases, strings.TrimSuffix(txt, "/"))
	})
	return releases, nil
}

func (opts options) walkDistroVersion(release string) ([]string, error) {
	u, err := url.JoinPath(opts.baseURL, release)
	if err != nil {
		return nil, errors.Wrap(err, "join url path")
	}

	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(opts.retry), utilhttp.WithClientHTTPClient(opts.httpClient)).Get(u)
	if err != nil {
		return nil, errors.Wrapf(err, "fetch alpine linux %s index of", release)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	d, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		return nil, errors.Wrap(err, "parse as html")
	}

	var files []string
	d.Find("a").Each(func(_ int, selection *goquery.Selection) {
		txt := selection.Text()
		if !strings.HasSuffix(txt, ".json") {
			return
		}
		files = append(files, txt)
	})
	return files, nil
}
