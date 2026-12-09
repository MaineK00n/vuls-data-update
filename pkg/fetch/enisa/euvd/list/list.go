package list

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"sync"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"
	"golang.org/x/sync/errgroup"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://euvdservices.enisa.europa.eu/api/search"

// maxCatchUps bounds the catch-ups after paging. One after the first fetches
// only what changed since the one before, a page or so.
const maxCatchUps = 5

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

func (r concurrencyOption) apply(opts *options) {
	opts.concurrency = int(r)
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
		baseURL: baseURL,
		dir:     filepath.Join(util.CacheDir(), "fetch", "enisa", "euvd", "list"),
		retry:   5,
		// One goroutine. More do not page faster, as the API answers 403
		// past roughly 40-50 requests a minute, and they lose entries: they
		// drift apart, and when the list shifts down while one is a page
		// ahead of another, the entries crossing from the page fetched after
		// the shift into the page fetched before it are on neither. Those
		// entries did not change, so catching up does not find them.
		concurrency: 1,
		wait:        1 * time.Second,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch European Union Vulnerability Database (EUVD) List")
	if err := options.fetch(); err != nil {
		return errors.Wrap(err, "fetch")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

func (opts options) fetch() error {
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(opts.retry), utilhttp.WithClientHTTPClient(opts.httpClient), utilhttp.WithClientCheckRetry(checkRetry))

	u, err := url.Parse(opts.baseURL)
	if err != nil {
		return errors.Wrap(err, "parse URL")
	}

	// The list comes newest dateUpdated first, and paging through it takes
	// hours. An entry updated meanwhile moves to the top, and the entries
	// above its old place shift one down: if that place was on a page not
	// fetched yet, no page fetched has the entry. written holds the
	// dateUpdated of every entry written, for catching up to tell what
	// changed since.
	written := make(map[string]string)

	r, err := opts.pageThrough(client, u, written)
	if err != nil {
		return errors.Wrap(err, "page through")
	}

	// The list held still if every page reported the same total, and paging
	// got that many entries.
	if len(r.totals) != 1 || len(written) != r.last {
		slog.Info("Catch up with the EUVD List entries that changed while paging", slog.Int("written", len(written)), slog.Int("total", r.last))
		for i := 1; ; i++ {
			still, err := opts.catchUp(client, u, written)
			if err != nil {
				return errors.Wrap(err, "catch up")
			}
			if still {
				break
			}
			if i == maxCatchUps {
				return errors.Errorf("the list kept changing through %d catch-ups", maxCatchUps)
			}
		}
	}

	// Catching up finds what moved to the top. An entry that shifted onto a
	// page fetched already otherwise, shuffled among entries tied on
	// dateUpdated say, is still missing.
	if len(written) < r.last {
		return errors.Errorf("unexpected number of entries written. expected: >= %d, actual: %d", r.last, len(written))
	}

	return nil
}

// paging is what the pages of a pass through the list reported.
type paging struct {
	totals map[int]struct{} // every total reported
	last   int              // the total reported last
}

// pageThrough fetches every page of the list and writes the entries on it.
func (opts options) pageThrough(client *utilhttp.Client, u *url.URL, written map[string]string) (paging, error) {
	var (
		mu sync.Mutex
		r  = paging{totals: make(map[int]struct{})}
	)

	bar := progressbar.Default(-1, "Paging EUVD List")
	g, _ := errgroup.WithContext(context.TODO())
	g.SetLimit(opts.concurrency)
	for i := 0; i < opts.concurrency; i++ {
		g.Go(func() error {
			for p := i; ; p += opts.concurrency {
				res, err := opts.get(client, u, p)
				if err != nil {
					return errors.Wrapf(err, "fetch page %d", p)
				}

				mu.Lock()
				r.totals[res.Total] = struct{}{}
				r.last = res.Total
				mu.Unlock()

				if len(res.Items) == 0 {
					return nil
				}

				for _, item := range res.Items {
					if err := opts.write(item); err != nil {
						return errors.Wrapf(err, "write %s", item.ID)
					}

					mu.Lock()
					written[item.ID] = item.DateUpdated
					mu.Unlock()
				}

				time.Sleep(opts.wait)
				_ = bar.Add(1)
			}
		})
	}
	if err := g.Wait(); err != nil {
		return paging{}, errors.Wrap(err, "err in goroutine")
	}
	_ = bar.Close()

	return r, nil
}

// catchUp fetches the list again from the top, down to the first entry that
// is as written, and writes the entries above it: what was updated or
// published since. It reports whether the list held still meanwhile; if not,
// entries may have moved past it again.
func (opts options) catchUp(client *utilhttp.Client, u *url.URL, written map[string]string) (bool, error) {
	var (
		got    = make(map[string]struct{})
		totals = make(map[int]struct{})
		still  = true
	)
	for p := 0; ; p++ {
		time.Sleep(opts.wait)

		res, err := opts.get(client, u, p)
		if err != nil {
			return false, errors.Wrapf(err, "fetch page %d", p)
		}
		totals[res.Total] = struct{}{}

		reached := len(res.Items) == 0
		for _, item := range res.Items {
			if _, ok := got[item.ID]; ok {
				// An earlier page had it too: the list shifted down between
				// the two, as an entry was updated or published.
				still = false
				continue
			}
			got[item.ID] = struct{}{}

			if d, ok := written[item.ID]; ok && d == item.DateUpdated {
				reached = true
				continue
			}

			if err := opts.write(item); err != nil {
				return false, errors.Wrapf(err, "write %s", item.ID)
			}
			written[item.ID] = item.DateUpdated
		}
		if reached {
			return still && len(totals) == 1, nil
		}
	}
}

// get fetches one page of the list.
func (opts options) get(client *utilhttp.Client, u *url.URL, page int) (response, error) {
	q := u.Query()
	q.Set("size", "100")
	q.Set("page", fmt.Sprintf("%d", page))
	// u is shared by every goroutine: setting the query on it lets
	// another one overwrite the page before this one reads it back.
	pageURL := u.Clone()
	pageURL.RawQuery = q.Encode()

	resp, err := client.Get(pageURL.String())
	if err != nil {
		return response{}, errors.Wrap(err, "get")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return response{}, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var res response
	if err := json.UnmarshalRead(resp.Body, &res); err != nil {
		return response{}, errors.Wrap(err, "decode json")
	}

	return res, nil
}

// write writes an entry to <dir>/<year>/<ID>.json.
func (opts options) write(item Item) error {
	ss, err := util.Split(item.ID, "-", "-")
	if err != nil {
		return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "EUVD-yyyy-\\d{4,}", item.ID)
	}

	p, err := utilfilepath.Join(opts.dir, ss[1], fmt.Sprintf("%s.json", item.ID))
	if err != nil {
		return errors.Wrap(err, "join")
	}

	if err := util.Write(p, item); err != nil {
		return errors.Wrapf(err, "write %s", p)
	}

	return nil
}

func checkRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if shouldRetry, err := retryablehttp.ErrorPropagatedRetryPolicy(ctx, resp, err); shouldRetry {
		return shouldRetry, errors.Wrap(err, "retry policy")
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return false, nil
	case http.StatusForbidden:
		return true, errors.Errorf("unexpected HTTP status %s", resp.Status)
	default:
		return false, errors.Errorf("unexpected HTTP status %s", resp.Status)
	}
}
