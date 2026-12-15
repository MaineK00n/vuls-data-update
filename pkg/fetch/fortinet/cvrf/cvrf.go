package cvrf

import (
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURL = "https://www.fortiguard.com/psirt/cvrf/%s"

// maxQuotedBody is how many bytes, at most, of a body that is not CVRF the
// error quotes. Such a body is a page, such as a bot check, that can run to
// kilobytes, and every advisory answered with one fails with it, so only its
// start is quoted.
const maxQuotedBody = 512

type options struct {
	dataURL     string
	dir         string
	retry       int
	concurrency int
	wait        time.Duration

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

type concurrencyOption int

func (c concurrencyOption) apply(opts *options) {
	opts.concurrency = int(c)
}

func WithConcurrency(concurrency int) Option {
	return concurrencyOption(concurrency)
}

type waitOption time.Duration

func (w waitOption) apply(opts *options) {
	opts.wait = time.Duration(w)
}

func WithWait(wait time.Duration) Option {
	return waitOption(wait)
}

func Fetch(args []string, opts ...Option) error {
	options := &options{
		dataURL:     dataURL,
		dir:         filepath.Join(util.CacheDir(), "fetch", "fortinet", "cvrf"),
		retry:       3,
		concurrency: 4,
		wait:        1 * time.Second,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Fortinet CVRF")

	urls := make([]string, 0, len(args))
	for _, arg := range args {
		urls = append(urls, fmt.Sprintf(options.dataURL, arg))
	}

	if err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).PipelineGet(urls, options.concurrency, options.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if err != nil {
			return errors.Wrapf(err, "parse media type %q", resp.Header.Get("Content-Type"))
		}

		if !slices.Contains([]string{"application/xml", "text/xml"}, mediaType) {
			bs, err := io.ReadAll(io.LimitReader(resp.Body, maxQuotedBody+1))
			if err != nil {
				return errors.Wrapf(err, "read the body of media type %q", mediaType)
			}
			if len(bs) > maxQuotedBody {
				_, _ = io.Copy(io.Discard, resp.Body)
				return errors.Errorf("unexpected media type %q. response body, cut to %d bytes: %q", mediaType, maxQuotedBody, bs[:maxQuotedBody])
			}
			return errors.Errorf("unexpected media type %q. response body: %q", mediaType, bs)
		}

		var a CVRF
		if err := xml.NewDecoder(resp.Body).Decode(&a); err != nil {
			return errors.Wrap(err, "decode xml")
		}

		ss, err := util.Split(a.DocumentTracking.Identification.ID, "-", "-", "-")
		if err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "FG-IR-yy-\\d+", a.DocumentTracking.Identification.ID)
		}
		t, err := time.Parse("06", strings.TrimPrefix(ss[2], "0"))
		if err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "FG-IR-yy-\\d+", a.DocumentTracking.Identification.ID)
		}

		// CVRF requires a DocumentTitle and does not allow it to be empty, so a
		// document without one is not valid CVRF. The title is also what names
		// the advisory's CSAF, so writing the record anyway would only hand the
		// problem to whoever reads it next.
		if strings.TrimSpace(a.DocumentTitle) == "" {
			return errors.Errorf("no DocumentTitle in the CVRF for %s, which CVRF requires", a.DocumentTracking.Identification.ID)
		}

		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), t.Format("2006"), fmt.Sprintf("%s.json", a.DocumentTracking.Identification.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, a); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}

		return nil
	}); err != nil {
		return errors.Wrap(err, "pipeline get")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
