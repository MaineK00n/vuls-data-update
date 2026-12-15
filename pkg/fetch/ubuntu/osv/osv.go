package osv

import (
	"archive/tar"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
	utilxz "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/xz"
)

const dataURL = "https://security-metadata.canonical.com/osv/osv-all.tar.xz"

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "ubuntu", "osv"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Ubuntu OSV")
	// A response cut off partway through its body, as by an HTTP/2 stream
	// error or a connection reset, would fail the fetch where the archive is
	// read, out of reach of the retries. The archive, some tens of megabytes,
	// is written whole to a temporary file first, which has such a cut retried
	// like a request that got no response.
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(utilhttp.SpoolBody(options.httpClient))).Get(options.dataURL)
	if err != nil {
		return errors.Wrap(err, "fetch osv data")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	xr, err := utilxz.NewReader(resp.Body)
	if err != nil {
		return errors.Wrap(err, "create xz reader")
	}

	tr := tar.NewReader(xr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.Wrap(err, "next tar reader")
		}

		if hdr.FileInfo().IsDir() {
			continue
		}

		if filepath.Ext(hdr.Name) != ".json" {
			continue
		}

		var a OSV
		if err := json.UnmarshalRead(tr, &a); err != nil {
			return errors.Wrap(err, "decode json")
		}

		switch {
		case strings.HasPrefix(a.ID, "UBUNTU-CVE-"):
			splitted, err := util.Split(strings.TrimPrefix(a.ID, "UBUNTU-CVE-"), "-")
			if err != nil {
				return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "UBUNTU-CVE-yyyy-\\d{4,}", a.ID)
			}
			if _, err := time.Parse("2006", splitted[0]); err != nil {
				return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "UBUNTU-CVE-yyyy-\\d{4,}", a.ID)
			}

			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "CVE", splitted[0], fmt.Sprintf("%s.json", a.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, a); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		case strings.HasPrefix(a.ID, "USN-"):
			t, err := time.Parse(time.RFC3339Nano, a.Published)
			if err != nil {
				return errors.Errorf("unexpected published format. expected: %q, actual: %q", time.RFC3339Nano, a.Published)
			}

			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "USN", fmt.Sprintf("%d", t.Year()), fmt.Sprintf("%s.json", a.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, a); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		case strings.HasPrefix(a.ID, "LSN-"):
			t, err := time.Parse(time.RFC3339Nano, a.Published)
			if err != nil {
				return errors.Errorf("unexpected published format. expected: %q, actual: %q", time.RFC3339Nano, a.Published)
			}

			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "LSN", fmt.Sprintf("%d", t.Year()), fmt.Sprintf("%s.json", a.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, a); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		default:
			return errors.Errorf("unexpected ID prefix. expected: %q, actual: %q", []string{"UBUNTU-CVE-", "USN-", "LSN-"}, a.ID)
		}
	}

	// The tar reader stops at the end of the archive. Reading the xz stream to
	// its end is what makes a stream cut off or damaged after it an error.
	if _, err := io.Copy(io.Discard, xr); err != nil {
		return errors.Wrap(err, "read the rest of the xz stream")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
