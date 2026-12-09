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

// maxCatchUps bounds the catch-ups after paging: as long as the list did not
// hold still during one, another follows.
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

	if options.concurrency < 1 {
		return errors.Errorf("unexpected concurrency. expected: >= 1, actual: %d", options.concurrency)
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
	// fetched yet, no page fetched has the entry, and if it was on a page
	// fetched already, the entry was fetched as it was before. written holds
	// the dateUpdated of every entry written, for catching up to tell what
	// changed since, and caught the entries catching up wrote.
	written := make(map[string]string)

	shrank, err := opts.pageThrough(client, u, written)
	if err != nil {
		return errors.Wrap(err, "page through")
	}

	caught := make(map[string]struct{})
	var c caughtUp
	for i := 1; ; i++ {
		c, err = opts.catchUp(client, u, written, caught)
		if err != nil {
			return errors.Wrap(err, "catch up")
		}
		if c.still {
			break
		}
		if i == maxCatchUps {
			slog.Warn("EUVD List kept changing while catching up, so an entry updated meanwhile may be missing or out of date", slog.Int("catch-ups", maxCatchUps))
			break
		}
	}

	// Catching up finds what moved to the top. An entry that shifted onto a
	// page fetched already otherwise is still missing: one carried up as an
	// entry above it was deleted, or one shuffled among entries tied on
	// dateUpdated, say. A deletion shows as the list shrinking, and not in
	// the count, as the deleted entry was written. Warn rather than fail:
	// failing would throw away hours of paging over an entry or two.
	if shrank {
		slog.Warn("EUVD List shrank while paging, so an entry that shifted onto a page fetched already may be missing")
	}
	if len(written) < c.total {
		slog.Warn("EUVD List entries are missing: fewer were written than the list holds", slog.Int("written", len(written)), slog.Int("total", c.total))
	}

	return nil
}

// pageThrough fetches every page of the list and writes the entries on it.
// It reports whether the list shrank meanwhile.
func (opts options) pageThrough(client *utilhttp.Client, u *url.URL, written map[string]string) (bool, error) {
	var (
		mu     sync.Mutex
		top    int  // the highest total a page reported so far
		shrank bool // a page reported a total lower than one before it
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

				// Writing an entry and recording it hold one lock: else
				// another goroutine could write the same entry, fetched as
				// it was at another time, in between, and leave the file
				// other than recorded.
				mu.Lock()
				// A deletion shifts the entries after it one up, so the
				// first on a page not fetched yet may cross onto one fetched
				// already. It did not change, so catching up does not find it.
				if res.Total < top {
					shrank = true
				}
				top = max(top, res.Total)
				for _, item := range res.Items {
					if err := opts.write(item); err != nil {
						mu.Unlock()
						return errors.Wrapf(err, "write %s", item.ID)
					}
					written[item.ID] = item.DateUpdated
				}
				mu.Unlock()

				if len(res.Items) == 0 {
					return nil
				}

				time.Sleep(opts.wait)
				_ = bar.Add(1)
			}
		})
	}
	if err := g.Wait(); err != nil {
		return false, errors.Wrap(err, "err in goroutine")
	}
	_ = bar.Close()

	return shrank, nil
}

// caughtUp is how a catch-up went.
type caughtUp struct {
	// still is whether what it read is the list as it was when it read the
	// first page: no entry crossed from one page it read to another while
	// it read them. An entry updated on a page it had read moves to the top
	// without carrying any onto a page it reads after, so the list can
	// change and a catch-up still hold: like an entry updated once the fetch
	// is done, that one is the next fetch's.
	still bool
	total int // the total the last page it read reported
}

// catchUp reads the list again from the top, down to the first entry as
// paging wrote it, and writes every entry it reads that is not as written:
// as an update moves an entry to the top, the ones above that entry were
// updated or published since paging. It does not stop at an entry as an
// earlier catch-up wrote it: that catch-up may not have held still, and an
// entry it skipped may since have been carried below the ones it wrote.
func (opts options) catchUp(client *utilhttp.Client, u *url.URL, written map[string]string, caught map[string]struct{}) (caughtUp, error) {
	var (
		got     = make(map[string]struct{})
		totals  = make(map[int]struct{})
		still   = true
		reached bool
	)
	for p := 0; ; p++ {
		time.Sleep(opts.wait)

		res, err := opts.get(client, u, p)
		if err != nil {
			return caughtUp{}, errors.Wrapf(err, "fetch page %d", p)
		}
		totals[res.Total] = struct{}{}

		for _, item := range res.Items {
			if _, ok := got[item.ID]; ok {
				// An earlier page had it too: the list shifted down between
				// the two, as an entry was updated or published.
				still = false
				continue
			}
			got[item.ID] = struct{}{}

			if d, ok := written[item.ID]; ok && d == item.DateUpdated {
				if _, ok := caught[item.ID]; !ok {
					reached = true
				}
				continue
			}

			if err := opts.write(item); err != nil {
				return caughtUp{}, errors.Wrapf(err, "write %s", item.ID)
			}
			written[item.ID] = item.DateUpdated
			caught[item.ID] = struct{}{}
		}

		if len(res.Items) == 0 || reached {
			// A total that changed shifted the list too, down or up.
			return caughtUp{still: still && len(totals) == 1, total: res.Total}, nil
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
