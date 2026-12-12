package product

import (
	"encoding/json/v2"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"

	jvnutil "github.com/MaineK00n/vuls-data-update/pkg/fetch/jvn/feed/util"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURL = "https://jvndb.jvn.jp/%s/feed/checksum.txt"

type options struct {
	lang     string
	dir      string
	dirGiven bool // WithDir was given, so WithLang leaves dir alone
	retry    int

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
	opts.dirGiven = true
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

type langOption string

func (l langOption) apply(opts *options) {
	opts.lang = string(l)
	if !opts.dirGiven {
		opts.dir = filepath.Join(util.CacheDir(), "fetch", "jvn", "feed", "product", string(l))
	}
}

// WithLang picks the language of the feeds: "ja", the default, or "en". Unless
// WithDir is given, the output goes to that language's default directory,
// <CacheDir>/fetch/jvn/feed/product/<lang>.
func WithLang(lang string) Option {
	return langOption(lang)
}

func Fetch(opts ...Option) error {
	options := &options{
		lang:  "ja",
		dir:   filepath.Join(util.CacheDir(), "fetch", "jvn", "feed", "product", "ja"),
		retry: 3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	switch options.lang {
	case "ja", "en":
	default:
		return errors.Errorf("unexpected lang. expected: %q, actual: %q", []string{"ja", "en"}, options.lang)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch JVNDB Product", slog.String("lang", options.lang))
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient), utilhttp.WithClientCheckRetry(jvnutil.CheckRetry)).Get(fmt.Sprintf(dataURL, options.lang))
	if err != nil {
		return errors.Wrap(err, "get checksum")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var cs []checksum
	if err := json.UnmarshalRead(resp.Body, &cs); err != nil {
		return errors.Wrap(err, "decode json")
	}

	var filtered []checksum
	for _, c := range cs {
		if strings.HasPrefix(c.Filename, "myjvn_product_") {
			filtered = append(filtered, c)
		}
	}

	slices.SortFunc(filtered, func(a, b checksum) int {
		at, aerr := time.Parse("2006/01/02 15:04:05", a.LastModified)
		bt, berr := time.Parse("2006/01/02 15:04:05", b.LastModified)
		if aerr != nil && berr != nil {
			return 0
		}
		if aerr != nil || at.Before(bt) {
			return -1
		}
		if berr != nil || at.After(bt) {
			return +1
		}
		return 0
	})

	slog.Info("Fetch JVNDB Product Feed", slog.String("feed", filtered[len(filtered)-1].Filename))
	resp, err = utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(filtered[len(filtered)-1].URL)
	if err != nil {
		return errors.Wrap(err, "fetch jvndb product")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var feed feed
	if err := xml.NewDecoder(resp.Body).Decode(&feed); err != nil {
		return errors.Wrap(err, "decode xml")
	}

	var ps []Product
	for _, v := range feed.VendorInfo.Vendor {
		for _, p := range v.Product {
			ps = append(ps, Product{
				Vid:   v.Vid,
				Vname: v.Vname,
				VCpe:  v.Cpe,
				Pid:   p.Pid,
				Pname: p.Pname,
				PCpe:  p.Cpe,
			})
		}
	}

	bar := progressbar.Default(int64(len(ps)))
	for _, p := range ps {
		dst, err := utilfilepath.Join(options.dir, p.Vid, fmt.Sprintf("%s.json", p.Pid))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(dst, p); err != nil {
			return errors.Wrapf(err, "write %s", dst)
		}

		_ = bar.Add(1)
	}
	_ = bar.Close()

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
