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
	"slices"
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
	var totals trend

	if err := opts.pageThrough(client, u, written, &totals); err != nil {
		return errors.Wrap(err, "page through")
	}

	caught := make(map[string]struct{})
	var c caughtUp
	for i := 1; ; i++ {
		c, err = opts.catchUp(client, u, written, caught, &totals)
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
	// entry above it was deleted while paging, or one shuffled among entries
	// tied on dateUpdated, say. The count shows a missing entry unless a
	// deletion hides it, as the deleted entry was written. A deletion shows
	// as a page reporting a lower total than one before it, unless an entry
	// published in between makes up for it. With more than one goroutine,
	// pages can report their totals out of order too, but the list changed
	// then, which loses entries between their pages as well.
	// Warn rather than fail: failing would throw away hours of paging over an
	// entry or two.
	if totals.fell {
		slog.Warn("EUVD List entries may be missing: a page reported a lower total than one before it")
	}
	if len(written) < c.total {
		slog.Warn("EUVD List entries are missing: fewer were written than the list holds", slog.Int("written", len(written)), slog.Int("total", c.total))
	}

	return nil
}

// trend follows the totals the pages report, in the order they come.
type trend struct {
	top  int  // the highest so far
	fell bool // one came lower than one before it
}

// add notes the total a page reported.
func (t *trend) add(total int) {
	if total < t.top {
		t.fell = true
	}
	t.top = max(t.top, total)
}

// pageThrough fetches every page of the list and writes the entries on it,
// noting in totals the totals the pages report.
func (opts options) pageThrough(client *utilhttp.Client, u *url.URL, written map[string]string, totals *trend) error {
	var mu sync.Mutex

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
				totals.add(res.Total)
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
		return errors.Wrap(err, "err in goroutine")
	}
	_ = bar.Close()

	return nil
}

// caughtUp is how a catch-up went.
type caughtUp struct {
	still bool // the list held still while it read
	total int  // the total the last page it read reported
}

// catchUp reads the list again from the top, past the first entry as paging
// wrote it and the entries tied with it on dateUpdated, and writes every
// entry it reads that is not as written. As an update moves an entry to the
// top, the ones above that entry were updated or published since paging,
// and so may the ones tied with it be: the list orders those by ID
// descending, so one updated after paging fetched that entry, but in the
// same second, can come below it. It does not stop at an entry as an earlier
// catch-up wrote it: that catch-up may not have held still, and an entry it
// missed may since have been carried below the ones it wrote.
func (opts options) catchUp(client *utilhttp.Client, u *url.URL, written map[string]string, caught map[string]struct{}, totals *trend) (caughtUp, error) {
	var (
		first   []Item                      // page 0 as it read it
		got     = make(map[string]struct{}) // the entries it read
		twice   bool                        // it read an entry twice
		seen    = make(map[int]struct{})    // the totals its pages reported
		anchor  string                      // the dateUpdated of the first entry as paging wrote it
		reached bool                        // it read that entry
		passed  bool                        // it read an entry below the ones tied with that one
	)
	for p := 0; ; p++ {
		time.Sleep(opts.wait)

		res, err := opts.get(client, u, p)
		if err != nil {
			return caughtUp{}, errors.Wrapf(err, "fetch page %d", p)
		}
		seen[res.Total] = struct{}{}
		totals.add(res.Total)
		if p == 0 {
			first = res.Items
		}

		for _, item := range res.Items {
			if reached && item.DateUpdated != anchor {
				passed = true
			}

			if _, ok := got[item.ID]; ok {
				// An earlier page had it too: the list shifted down between
				// the two.
				twice = true
				continue
			}
			got[item.ID] = struct{}{}

			if d, ok := written[item.ID]; ok && d == item.DateUpdated {
				if _, ok := caught[item.ID]; !ok && !reached {
					anchor, reached = item.DateUpdated, true
				}
				continue
			}

			if err := opts.write(item); err != nil {
				return caughtUp{}, errors.Wrapf(err, "write %s", item.ID)
			}
			written[item.ID] = item.DateUpdated
			caught[item.ID] = struct{}{}
		}

		if len(res.Items) == 0 || passed {
			if p == 0 {
				return caughtUp{still: true, total: res.Total}, nil
			}

			// An entry carried meanwhile from a page not read yet onto one
			// read was not read at all. A deletion carries the entries after
			// it up, but changes the total, unless a publication makes up for
			// it and carries them down again. An update or publication
			// carries an entry up, and the entries between its new place and
			// its old one down: the one carried onto the next page comes
			// twice, unless it was never read either, as an entry published
			// meanwhile was not. A publication comes to the top, though, so
			// page 0 then reads otherwise again. Only a burst of more than a
			// page of entries updated in one second could hide more: the
			// list orders entries tied on dateUpdated by ID, so an update
			// can then land below page 0.
			time.Sleep(opts.wait)
			again, err := opts.get(client, u, 0)
			if err != nil {
				return caughtUp{}, errors.Wrap(err, "fetch page 0 again")
			}
			seen[again.Total] = struct{}{}
			totals.add(again.Total)

			same := slices.EqualFunc(first, again.Items, func(a, b Item) bool {
				return a.ID == b.ID && a.DateUpdated == b.DateUpdated
			})
			return caughtUp{still: !twice && same && len(seen) == 1, total: again.Total}, nil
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
