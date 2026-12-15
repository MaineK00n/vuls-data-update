package csaf

import (
	"bufio"
	"encoding/json/jsontext"
	"encoding/json/v2"
	stderrors "errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://repo.openeuler.org/security/data/csaf/"

type options struct {
	baseURL     string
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

func Fetch(opts ...Option) error {
	options := &options{
		baseURL:     baseURL,
		dir:         filepath.Join(util.CacheDir(), "fetch", "openeuler", "csaf"),
		retry:       5,
		concurrency: 20,
		wait:        1 * time.Second,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	// repo.openeuler.org now and then cuts a response off partway through its
	// body, with an HTTP/2 stream error, a GOAWAY or a connection reset. Every
	// body here is a list or one of the documents, small enough to be read whole
	// first, which has such a cut retried like a request that got no response.
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(utilhttp.BufferBody(options.httpClient)))
	refs := 0
	for _, kind := range []string{"cve", "advisories"} {
		slog.Info("Fetch openEuler Security Advisories (CSAF)", slog.String("kind", kind))
		is, err := options.fetchCSAFIndex(client, kind)
		if err != nil {
			return errors.Wrapf(err, "fetch %s index", kind)
		}
		n, err := options.fetchCSAF(client, kind, is)
		if err != nil {
			return errors.Wrapf(err, "fetch %s", kind)
		}
		refs += n
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	// ProductIDs keeps the references upstream writes in place of product ID
	// lists, until no document holds one. This comes after EnsureWritten, so a
	// run that read no document at all fails as empty, not as stale. A run
	// that read only some of the documents, say from a cut-off index, can
	// still find none and fail here, so check what was written before
	// removing anything.
	if refs == 0 {
		return errors.New(`no document writes a product ID list as {"$ref": ...} any more; put []ProductID back in place of ProductIDs, and remove ProductIDs, hasRef and this check`)
	}

	return nil
}

func (o options) fetchCSAFIndex(client *utilhttp.Client, kind string) ([]string, error) {
	u, err := url.JoinPath(o.baseURL, kind, "index.txt")
	if err != nil {
		return nil, errors.Wrap(err, "url join")
	}

	resp, err := client.Get(u)
	if err != nil {
		return nil, errors.Wrapf(err, "fetch %s", u)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var ls []string
	scanner := bufio.NewScanner(resp.Body)
	for scanner.Scan() {
		ls = append(ls, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.Wrap(err, "scanner encounter error")
	}

	return ls, nil
}

// fetchCSAF fetches the documents is names, and returns how many of them write
// a product ID list as a reference (see ProductIDs).
func (o options) fetchCSAF(client *utilhttp.Client, kind string, is []string) (int, error) {
	us := make([]string, 0, len(is))
	for _, i := range is {
		u, err := url.JoinPath(o.baseURL, kind, i)
		if err != nil {
			return 0, errors.Wrap(err, "url join")
		}
		us = append(us, u)
	}

	var refs atomic.Int64
	if err := client.PipelineGet(us, o.concurrency, o.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		switch resp.StatusCode {
		case http.StatusOK:
			if resp.ContentLength == 0 {
				// e.g.
				// https://repo.openeuler.org/security/data/csaf/cve/2019/csaf-openeuler-cve-2019-25219.json
				// https://repo.openeuler.org/security/data/csaf/cve/2023/csaf-openEuler-cve-2023-52920.json
				return nil
			}

			var csaf CSAF
			if err := json.UnmarshalRead(resp.Body, &csaf); err != nil {
				if _, ok := stderrors.AsType[*jsontext.SyntacticError](err); ok {
					// e.g.
					// https://repo.openeuler.org/security/data/csaf/cve/2024/csaf-openeuler-cve-2024-50187.json
					return nil
				}
				return errors.Wrap(err, "decode json")
			}
			if csaf.hasRef() {
				refs.Add(1)
			}

			switch kind {
			case "cve":
				splitted, err := util.Split(csaf.Document.Tracking.ID, "-", "-")
				if err != nil {
					return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d+", csaf.Document.Tracking.ID)
				}

				p, err := utilfilepath.Join(filepath.Join(o.dir, "raw"), splitted[0], splitted[1], fmt.Sprintf("%s.json", csaf.Document.Tracking.ID))
				if err != nil {
					return errors.Wrap(err, "join")
				}

				if err := util.Write(p, csaf); err != nil {
					return errors.Wrapf(err, "write %s", p)
				}
			case "advisories":
				splitted, err := util.Split(csaf.Document.Tracking.ID, "-", "-", "-")
				if err != nil {
					return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "openEuler-SA-yyyy-\\d+", csaf.Document.Tracking.ID)
				}

				p, err := utilfilepath.Join(filepath.Join(o.dir, "raw"), splitted[1], splitted[2], fmt.Sprintf("%s.json", csaf.Document.Tracking.ID))
				if err != nil {
					return errors.Wrap(err, "join")
				}

				if err := util.Write(p, csaf); err != nil {
					return errors.Wrapf(err, "write %s", p)
				}
			default:
				return errors.Errorf("unexpected kind. expected: %q, actual: %q", []string{"cve", "advisories"}, kind)
			}

			return nil
		case http.StatusNotFound:
			// e.g.
			// https://repo.openeuler.org/security/data/csaf/advisories/2025/csaf-openeuler-sa-2025-1070.json
			// https://repo.openeuler.org/security/data/csaf/advisories/2025/csaf-openeuler-sa-2025-1071.json
			_, _ = io.Copy(io.Discard, resp.Body)
			return nil
		default:
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}
	}); err != nil {
		return 0, errors.Wrap(err, "pipeline get")
	}

	return int(refs.Load()), nil
}
