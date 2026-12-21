package list

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURL = "https://security.paloaltonetworks.com/json/?page=%d&limit=100&sort=doc"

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "paloalto", "list"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Palo Alto Networks Security Advisories (list)")

	var advs []Advisory
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))
	for i := 1; ; i++ {
		as, err := func() ([]Advisory, error) {
			resp, err := client.Get(fmt.Sprintf(options.dataURL, i))
			if err != nil {
				return nil, errors.Wrap(err, "fetch advisory")
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				_, _ = io.Copy(io.Discard, resp.Body)
				return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
			}

			var as []Advisory
			if err := json.UnmarshalRead(resp.Body, &as); err != nil {
				return nil, errors.Wrap(err, "decode json")
			}

			return as, nil
		}()
		if err != nil {
			return errors.Wrap(err, "fetch")
		}

		if len(as) == 0 {
			break
		}

		advs = append(advs, as...)
	}
	if len(advs) == 0 {
		return errors.Errorf("no advisories found")
	}

	bar := progressbar.Default(int64(len(advs)))
	for _, a := range advs {
		switch {
		case strings.HasPrefix(a.ID, "PAN-SA-"):
			splitted, err := util.Split(strings.TrimPrefix(a.ID, "PAN-SA-"), "-")
			if err != nil {
				return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "PAN-SA-yyyy-\\d{4,}", a.ID)
			}
			if _, err := time.Parse("2006", splitted[0]); err != nil {
				return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "PAN-SA-yyyy-\\d{4,}", a.ID)
			}

			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), splitted[0], fmt.Sprintf("%s.json", a.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, a); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		case strings.HasPrefix(a.ID, "CVE-"):
			splitted, err := util.Split(strings.TrimPrefix(a.ID, "CVE-"), "-")
			if err != nil {
				return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", a.ID)
			}
			if _, err := time.Parse("2006", splitted[0]); err != nil {
				return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", a.ID)
			}

			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), splitted[0], fmt.Sprintf("%s.json", a.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, a); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		default:
			return errors.Errorf("unexpected ID prefix. expected: %q, actual: %q", []string{"PAN-SA-", "CVE-"}, a.ID)
		}

		_ = bar.Add(1)
	}
	_ = bar.Close()

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
