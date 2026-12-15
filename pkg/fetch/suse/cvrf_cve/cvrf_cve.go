package cvrf_cve

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"context"
	"encoding/xml"
	stderrors "errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://ftp.suse.com/pub/projects/security/cvrf-cve.tar.bz2"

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "suse", "cvrf-cve"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch SUSE CVRF CVE")
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient), utilhttp.WithClientCheckRetry(checkRetry)).Get(options.baseURL)
	if err != nil {
		return errors.Wrap(err, "fetch suse cvrf cve")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	tr := tar.NewReader(bzip2.NewReader(resp.Body))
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

		if filepath.Ext(hdr.Name) != ".xml" {
			continue
		}

		var adv CVRF
		if err := xml.NewDecoder(tr).Decode(&adv); err != nil {
			return errors.Wrap(err, "decode xml")
		}

		splitted, err := util.Split(adv.DocumentTitle, "-", "-")
		if err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", adv.DocumentTitle)
		}
		if _, err := time.Parse("2006", splitted[1]); err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", adv.DocumentTitle)
		}

		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), splitted[1], fmt.Sprintf("%s.json", adv.DocumentTitle))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, adv); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

// checkRetry reads the archive whole before the response is handed on, and asks
// for it again where it does not read whole: a body cut off partway, an archive
// that ends partway through (as one still being written upstream, or one cut
// off on the way), and an XML file in it that ends partway through.
func checkRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	// The policy settles every request that failed, retried or not, such as
	// one whose context was cancelled: only a response it has nothing to say
	// about goes on, and that has one.
	if shouldRetry, err := retryablehttp.ErrorPropagatedRetryPolicy(ctx, resp, err); shouldRetry || err != nil {
		return shouldRetry, errors.Wrap(err, "retry policy")
	}

	// Any other status is for Fetch to report. Its body is no archive, and an
	// empty one would read as an archive that ends partway through.
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return true, errors.Wrap(err, "read all response body")
	}

	tr := tar.NewReader(bzip2.NewReader(bytes.NewReader(body)))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return true, errors.Wrap(err, "next tar reader")
			}
			return false, errors.Wrap(err, "next tar reader")
		}

		if hdr.FileInfo().IsDir() || filepath.Ext(hdr.Name) != ".xml" {
			continue
		}

		bs, err := io.ReadAll(tr)
		if err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return true, errors.Wrap(err, "read all tar reader")
			}
			return false, errors.Wrap(err, "read all tar reader")
		}

		var adv CVRF
		if err := xml.Unmarshal(bs, &adv); err != nil {
			if syntaxErr, ok := stderrors.AsType[*xml.SyntaxError](err); ok {
				return true, errors.Wrapf(syntaxErr, "decode xml. file: %q, body: %q", hdr.Name, string(bs))
			}
			return false, errors.Wrap(err, "decode xml")
		}
	}

	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewBuffer(body))

	return false, nil
}
