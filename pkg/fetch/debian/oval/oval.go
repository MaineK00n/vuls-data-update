package oval

import (
	"compress/bzip2"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"
	"golang.org/x/net/html/charset"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://www.debian.org/security/oval/"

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "debian", "oval"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Debian OVAL")
	ovals, err := options.walkIndexOf()
	if err != nil {
		return errors.Wrap(err, "walk index of")
	}

	for _, ovalname := range ovals {
		code := strings.TrimPrefix(strings.TrimSuffix(ovalname, ".xml.bz2"), "oval-definitions-")

		slog.Info("Fetch Debian OVAL", slog.String("codename", code))
		root, err := options.fetch(ovalname)
		if err != nil {
			return errors.Wrapf(err, "fetch debian %s oval", code)
		}

		slog.Info("Fetch Debian Definitions", slog.String("codename", code))
		bar := progressbar.Default(int64(len(root.Definitions.Definition)))
		for _, def := range root.Definitions.Definition {
			dst, err := utilfilepath.Join(options.dir, code, "definitions", fmt.Sprintf("%s.json", def.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(dst, def); err != nil {
				return errors.Wrapf(err, "write %s", dst)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch Debian Tests", slog.String("codename", code))
		bar = progressbar.Default(int64(len(root.Tests.Textfilecontent54Test) + len(root.Tests.UnameTest) + len(root.Tests.DpkginfoTest)))
		for _, test := range root.Tests.Textfilecontent54Test {
			dst, err := utilfilepath.Join(options.dir, code, "tests", "textfilecontent54_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(dst, test); err != nil {
				return errors.Wrapf(err, "write %s", dst)
			}
			_ = bar.Add(1)
		}
		for _, test := range root.Tests.UnameTest {
			dst, err := utilfilepath.Join(options.dir, code, "tests", "uname_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(dst, test); err != nil {
				return errors.Wrapf(err, "write %s", dst)
			}
			_ = bar.Add(1)
		}
		for _, test := range root.Tests.DpkginfoTest {
			dst, err := utilfilepath.Join(options.dir, code, "tests", "dpkginfo_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(dst, test); err != nil {
				return errors.Wrapf(err, "write %s", dst)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch Debian Objects", slog.String("codename", code))
		bar = progressbar.Default(int64(len(root.Objects.Textfilecontent54Object) + len(root.Objects.UnameObject) + len(root.Objects.DpkginfoObject)))
		for _, object := range root.Objects.Textfilecontent54Object {
			dst, err := utilfilepath.Join(options.dir, code, "objects", "textfilecontent54_object", fmt.Sprintf("%s.json", object.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(dst, object); err != nil {
				return errors.Wrapf(err, "write %s", dst)
			}
			_ = bar.Add(1)
		}
		for _, object := range root.Objects.UnameObject {
			dst, err := utilfilepath.Join(options.dir, code, "objects", "uname_object", fmt.Sprintf("%s.json", object.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(dst, object); err != nil {
				return errors.Wrapf(err, "write %s", dst)
			}
			_ = bar.Add(1)
		}
		for _, object := range root.Objects.DpkginfoObject {
			dst, err := utilfilepath.Join(options.dir, code, "objects", "dpkginfo_object", fmt.Sprintf("%s.json", object.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(dst, object); err != nil {
				return errors.Wrapf(err, "write %s", dst)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch Debian States", slog.String("codename", code))
		bar = progressbar.Default(int64(len(root.States.Textfilecontent54State) + len(root.States.DpkginfoState)))
		for _, state := range root.States.Textfilecontent54State {
			dst, err := utilfilepath.Join(options.dir, code, "states", "textfilecontent54_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(dst, state); err != nil {
				return errors.Wrapf(err, "write %s", dst)
			}
			_ = bar.Add(1)
		}
		for _, state := range root.States.DpkginfoState {
			dst, err := utilfilepath.Join(options.dir, code, "states", "dpkginfo_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(dst, state); err != nil {
				return errors.Wrapf(err, "write %s", dst)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()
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

	var ovals []string
	d.Find("a").Each(func(_ int, selection *goquery.Selection) {
		txt := selection.Text()
		if !strings.HasPrefix(txt, "oval-definitions-") {
			return
		}
		ovals = append(ovals, txt)
	})
	return ovals, nil
}

func (opts options) fetch(ovalname string) (*root, error) {
	u, err := url.JoinPath(opts.baseURL, ovalname)
	if err != nil {
		return nil, errors.Wrap(err, "join url path")
	}

	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(opts.retry), utilhttp.WithClientHTTPClient(opts.httpClient)).Get(u)
	if err != nil {
		return nil, errors.Wrapf(err, "fetch %s", u)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var r root
	d := xml.NewDecoder(bzip2.NewReader(resp.Body))
	d.CharsetReader = charset.NewReaderLabel

	if err := d.Decode(&r); err != nil {
		return nil, errors.Wrap(err, "decode xml")
	}

	return &r, nil
}
