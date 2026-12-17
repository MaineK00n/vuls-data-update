package msuc

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const msucURL = "https://www.catalog.update.microsoft.com"

// spaceless strips the whitespace the catalog lays its labelled rows out with.
var spaceless = strings.NewReplacer(" ", "", "\n", "")

type options struct {
	msucURL       string
	dir           string
	retry         int
	concurrency   int
	wait          time.Duration
	searchRetry   int
	searchWaitMin time.Duration
	searchWaitMax time.Duration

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

type searchRetryOption int

func (r searchRetryOption) apply(opts *options) {
	opts.searchRetry = int(r)
}

// WithSearchRetry sets how many more times the searches the catalog did not
// answer are asked again before the fetch fails.
func WithSearchRetry(retry int) Option {
	return searchRetryOption(retry)
}

type searchWaitMinOption time.Duration

func (w searchWaitMinOption) apply(opts *options) {
	opts.searchWaitMin = time.Duration(w)
}

// WithSearchWaitMin sets how long the fetch stays quiet before it first asks an
// unanswered search again. Each later pause is twice the one before.
func WithSearchWaitMin(wait time.Duration) Option {
	return searchWaitMinOption(wait)
}

type searchWaitMaxOption time.Duration

func (w searchWaitMaxOption) apply(opts *options) {
	opts.searchWaitMax = time.Duration(w)
}

// WithSearchWaitMax sets the longest pause before an unanswered search is asked
// again.
func WithSearchWaitMax(wait time.Duration) Option {
	return searchWaitMaxOption(wait)
}

func Fetch(queries []string, opts ...Option) error {
	options := &options{
		msucURL:       msucURL,
		dir:           filepath.Join(util.CacheDir(), "fetch", "microsoft", "msuc"),
		retry:         3,
		concurrency:   5,
		wait:          1 * time.Second,
		searchRetry:   6,
		searchWaitMin: 30 * time.Second,
		searchWaitMax: 16 * time.Minute,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Windows Microsoft Software Update Catalog")

	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))
	uids, err := options.search(client, util.Unique(queries))
	if err != nil {
		return errors.Wrap(err, "search")
	}

	// The catalog answers some update pages with Thanks.aspx instead of the
	// page itself. The update's supersededby list is then unreadable, so the
	// walk stops there and everything behind it is missed; record the misses so
	// a truncated crawl leaves a trace in the log.
	var unavailable []string

	// The .NET Framework rollups the crawl meets are written out only once
	// their download files are known.
	var rollups []*Update

	uidmap := make(map[string]struct{})
	for len(uids) > 0 {
		slog.Info("Search Update IDs", slog.Int("count", len(uids)))
		for _, uid := range uids {
			uidmap[uid] = struct{}{}
		}

		next, gone, rs, err := options.crawl(client, uids)
		if err != nil {
			return errors.Wrap(err, "crawl")
		}
		unavailable = append(unavailable, gone...)
		rollups = append(rollups, rs...)

		uids = make([]string, 0, len(next))
		for _, uid := range next {
			if _, ok := uidmap[uid]; ok {
				continue
			}
			uids = append(uids, uid)
		}
		uids = util.Unique(uids)
	}

	if err := options.download(client, rollups); err != nil {
		return errors.Wrap(err, "download")
	}

	// Name all of them. Whether a run meets the same updates every time, which
	// is expiry, or a different set each time, which is not, is the whole of
	// what says whether being refused a page should fail a fetch the way being
	// refused an answer to a search does -- and a sample cannot be compared
	// across runs.
	if len(unavailable) > 0 {
		slog.Warn("update pages were not served, so their supersedence chains were not walked",
			slog.Int("count", len(unavailable)),
			slog.String("updateids", joinSorted(unavailable)))
	}
	// Count the records written rather than the updates walked: the crawl
	// either parses an update into a record or is refused it with Thanks.aspx,
	// and reporting the refused ones as fetched would be the same overstatement
	// this fetcher exists to stop making.
	slog.Info("Fetched updates", slog.Int("count", len(uidmap)-len(unavailable)))

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

// crawl fetches one round of update pages, writing each out and returning the
// updates they say supersede them, the ones the catalog would not serve, and
// the .NET Framework rollups, which are left for download to write out.
func (opts options) crawl(client *utilhttp.Client, uids []string) ([]string, []string, []*Update, error) {
	us := make([]string, 0, len(uids))
	for _, uid := range uids {
		us = append(us, fmt.Sprintf("%s/ScopedViewInline.aspx?updateid=%s", opts.msucURL, uid))
	}

	nextChan := make(chan []string, len(us))
	unavailableChan := make(chan string, len(us))
	rollupChan := make(chan *Update, len(us))
	if err := client.PipelineGet(us, opts.concurrency, opts.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		switch path.Base(resp.Request.URL.Path) {
		case "ScopedViewInline.aspx":
			v, err := parseView(resp.Body, resp.Request.URL.Query().Get("updateid"))
			if err != nil {
				return errors.Wrap(err, "parse view")
			}

			var next []string
			for _, s := range v.Supersededby {
				next = append(next, s.UpdateID)
			}
			nextChan <- next

			if dotNETRollupTitleRE.MatchString(v.Title) {
				rollupChan <- v
				return nil
			}

			p, err := utilfilepath.Join(opts.dir, fmt.Sprintf("%s.json", v.UpdateID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, v); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}

			return nil
		case "Thanks.aspx":
			switch id := resp.Request.URL.Query().Get("id"); id {
			case "190":
				// Nothing here to parse, but a connection only goes back to the
				// pool once its body has reached EOF, and the crawl carries on
				// from this one. The branches below end the run, so they need
				// not bother.
				_, _ = io.Copy(io.Discard, resp.Body)

				unavailableChan <- requestUpdateID(resp.Request)
				return nil
			default:
				return errors.Errorf("unexpected Thanks.aspx id. expected: %q, actual: %q", []string{"190"}, id)
			}
		default:
			return errors.Errorf("unexpected url path. expected: %q, actual: %q", []string{"ScopedViewInline.aspx", "Thanks.aspx"}, path.Base(resp.Request.URL.Path))
		}
	}); err != nil {
		return nil, nil, nil, errors.Wrap(err, "pipeline get")
	}
	close(nextChan)
	close(unavailableChan)
	close(rollupChan)

	return slices.Concat(drain(nextChan)...), drain(unavailableChan), drain(rollupChan), nil
}

// dotNETRollupTitleRE matches the titles of the monthly .NET Framework
// rollups, from "May, 2017 Security and Quality Rollup for .NET Framework ..."
// to "2026-12 Cumulative Update for .NET Framework 3.5, 4.7.2 and 4.8 for
// Windows Server 2019 for x64 (KB5139772)".
//
// Such a rollup installs one package per .NET Framework version, and each
// package has a KB number of its own: KB5139772 installs KB5137289 (.NET
// Framework 3.5 and 4.8) and KB5137290 (3.5 and 4.7.2). CVRF gives the
// packages' KB numbers as the fixes (CVE-2026-142748 names KB5137289 for
// Windows Server 2019), while a machine's update history lists the rollup only.
// Neither the update page nor its supersedence lists name the packages; the
// names of the files the rollup downloads do
// (windows10.0-kb5137289-x64-ndp48_<sha1>.msu).
//
// The download dialog answers for one update per request, so it is asked about
// these updates only: about 2,400 of the 25,000 updates the crawl met in
// December 2026, each of which already costs a page request.
var dotNETRollupTitleRE = regexp.MustCompile(`^(?:\d{4}-\d{2}|[A-Z][a-z]+, \d{4}) (?:Cumulative Update(?: Preview)?|Security and Quality Rollup|Security Only Update) for \.NET Framework `)

// download asks the catalog's download dialog for the files of each update,
// and writes the update out with them.
func (opts options) download(client *utilhttp.Client, us []*Update) error {
	if len(us) == 0 {
		return nil
	}

	slog.Info("Fetch download files", slog.Int("count", len(us)))

	header := make(http.Header)
	header.Add("Content-Type", "application/x-www-form-urlencoded")

	um := make(map[string]*Update, len(us))
	reqs := make([]*retryablehttp.Request, 0, len(us))
	for _, u := range us {
		bs, err := json.Marshal([]dialogUpdate{{UIDInfo: u.UpdateID, UpdateID: u.UpdateID}})
		if err != nil {
			return errors.Wrap(err, "marshal update ids")
		}

		req, err := utilhttp.NewRequest(http.MethodPost, fmt.Sprintf("%s/DownloadDialog.aspx", opts.msucURL), utilhttp.WithRequestHeader(header), utilhttp.WithRequestBody([]byte(url.Values{"updateIDs": []string{string(bs)}}.Encode())))
		if err != nil {
			return errors.Wrap(err, "new request")
		}
		reqs = append(reqs, req)
		um[u.UpdateID] = u
	}

	if err := client.PipelineDo(reqs, opts.concurrency, opts.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		// The catalog redirects a request it cannot answer to an error page,
		// which it serves with HTTP 200.
		if base := path.Base(resp.Request.URL.Path); base != "DownloadDialog.aspx" {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("unexpected url path. expected: %q, actual: %q", "DownloadDialog.aspx", base)
		}

		uid, fs, err := parseDownloadDialog(resp.Body)
		if err != nil {
			return errors.Wrap(err, "parse download dialog")
		}

		// Each update is asked about once, so each one is set by one
		// continuation only, as long as the dialog answers for the update it
		// was asked about.
		if asked := requestDialogUpdateID(resp.Request); uid != asked {
			return errors.Errorf("unexpected update in download dialog. expected: %q, actual: %q", asked, uid)
		}
		u, ok := um[uid]
		if !ok {
			return errors.Errorf("download dialog answered for update %q, which was not asked about", uid)
		}
		u.DownloadFiles = fs

		p, err := utilfilepath.Join(opts.dir, fmt.Sprintf("%s.json", u.UpdateID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, u); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}

		return nil
	}); err != nil {
		return errors.Wrap(err, "pipeline do")
	}

	return nil
}

// dialogUpdate is how the catalog's own pages name an update to the download
// dialog.
type dialogUpdate struct {
	Size      int    `json:"size"`
	Languages string `json:"languages"`
	UIDInfo   string `json:"uidInfo"`
	UpdateID  string `json:"updateID"`
}

var (
	dialogUpdateIDRE = regexp.MustCompile(`downloadInformation\[0\]\.updateID\s*=\s*'([^']*)'`)
	dialogFileRE     = regexp.MustCompile(`downloadInformation\[0\]\.files\[(\d+)\]\.(url|fileName)\s*=\s*'([^']*)'`)
)

// parseDownloadDialog reads the update a download dialog answers for and the
// files it lists. The dialog hands them to its script as assignments to
// downloadInformation[0], one statement per field.
func parseDownloadDialog(rd io.Reader) (string, []DownloadFile, error) {
	bs, err := io.ReadAll(rd)
	if err != nil {
		return "", nil, errors.Wrap(err, "read all")
	}

	// The page declares downloadInformation whether or not it was handed an
	// update, so an update ID assigned to it is what says the dialog answered.
	m := dialogUpdateIDRE.FindSubmatch(bs)
	if m == nil {
		return "", nil, errors.New("download dialog names no update; this is not the page the parser expects")
	}
	uid := string(m[1])

	fm := make(map[int]*DownloadFile)
	for _, m := range dialogFileRE.FindAllSubmatch(bs, -1) {
		i, err := strconv.Atoi(string(m[1]))
		if err != nil {
			return "", nil, errors.Wrapf(err, "parse file index %q", m[1])
		}
		if fm[i] == nil {
			fm[i] = &DownloadFile{}
		}
		switch string(m[2]) {
		case "url":
			fm[i].URL = string(m[3])
		case "fileName":
			fm[i].FileName = string(m[3])
		}
	}

	// Every update the dialog is asked about here downloads something. An
	// update recorded without its files would read as one that installs only
	// itself, which is the gap the files are fetched to close.
	if len(fm) == 0 {
		return "", nil, errors.Errorf("download dialog lists no files for update %s", uid)
	}

	fs := make([]DownloadFile, 0, len(fm))
	for i, f := range fm {
		if f.FileName == "" || f.URL == "" {
			return "", nil, errors.Errorf("download dialog lists file %d of update %s without a name or a URL. file name: %q, url: %q", i, uid, f.FileName, f.URL)
		}
		fs = append(fs, *f)
	}
	// The dialog's order is not a property of the files; sort so that a run
	// that meets the same files writes the same record.
	slices.SortFunc(fs, func(a, b DownloadFile) int {
		return cmp.Or(cmp.Compare(a.FileName, b.FileName), cmp.Compare(a.URL, b.URL))
	})

	return uid, fs, nil
}

// search asks the catalog for the update IDs of the queries.
//
// Since late October 2026 the catalog has answered a leg of vuls-data-db's
// matrix about 200 searches and then none, whatever it asked -- 200 of 300, 212
// of 489 -- where on 2026-10-15 a leg had all 392 of its searches answered. It
// reads as a quota over a window, and a client that keeps asking keeps such a
// quota spent; on support.microsoft.com, going quiet is what clears it (see the
// servicing fetcher).
//
// So the searches left unanswered are not asked again at once. The fetch goes
// quiet for searchWaitMin, then asks one of them on its own, and asks the rest
// only once that one is answered. Each pause is twice the last, none is longer
// than searchWaitMax, and there are at most searchRetry of them. The log says what
// each pass and each probe got answered, which is what tells how long the
// catalog's window is.
func (opts options) search(client *utilhttp.Client, queries []string) ([]string, error) {
	slog.Info("Search queries", slog.Int("count", len(queries)))

	var uids, missed, silent []string
	remaining, wait, retries := queries, min(opts.searchWaitMin, opts.searchWaitMax), 0
	for pass := 0; len(remaining) > 0; pass++ {
		us, miss, s, err := opts.searchOnce(client, remaining)
		if err != nil {
			return nil, errors.Wrapf(err, "search once, pass %d", pass)
		}
		slog.Info("Search pass", slog.Int("pass", pass), slog.Int("asked", len(remaining)), slog.Int("unanswered", len(s)))
		uids, missed, silent, remaining = append(uids, us...), append(missed, miss...), s, nil

		for len(silent) > 0 && retries < opts.searchRetry {
			slog.Warn("search queries were not answered; pausing before asking one of them again", slog.Int("unanswered", len(silent)), slog.Duration("wait", wait))
			time.Sleep(wait)
			wait, retries = min(2*wait, opts.searchWaitMax), retries+1

			us, miss, s, err := opts.searchOnce(client, silent[:1])
			if err != nil {
				return nil, errors.Wrapf(err, "search once, retry %d", retries)
			}
			slog.Info("Search probe", slog.String("query", silent[0]), slog.Bool("answered", len(s) == 0))
			if len(s) == 0 {
				uids, missed, remaining, silent = append(uids, us...), append(missed, miss...), silent[1:], nil
			}
		}
	}
	uids = util.Unique(uids)

	slog.Info("Search results", slog.Int("queries", len(queries)), slog.Int("no_result", len(missed)), slog.Int("unanswered", len(silent)), slog.Int("update_ids", len(uids)), slog.Int("retries", retries))

	// Failing here is what keeps the caller from publishing a silently short
	// result over the last good one. Name the queries as well as counting them:
	// whether the catalog stopped answering across the board or only for some
	// of them is what a retry is decided on, and both are bounded by the seed
	// list, so neither list runs away.
	if len(silent) > 0 {
		slog.Warn("search queries were not answered", slog.Int("count", len(silent)), slog.String("queries", joinSorted(silent)))
		return nil, errors.Errorf("%d of %d search queries were answered with neither results nor a no-result message, after %d retries; the catalog is likely throttling", len(silent), len(queries), retries)
	}

	// Updates get expired out of the catalog, so a query finding nothing is
	// normal on its own -- across three of the seed lists vuls-data-db fetches
	// with, 0.00, 0.10 and 0.40 of the seeds miss that way. Naming the ones
	// that missed, rather than only counting them, is what lets a seed list be
	// pruned: these are the seeds the catalog has nothing left for.
	if len(missed) > 0 {
		slog.Warn("search queries found nothing", slog.Int("count", len(missed)), slog.String("queries", joinSorted(missed)))
	}

	// Finding nothing anywhere, though, is a seed list that has stopped
	// describing anything the catalog still holds, and handing back an empty
	// result would let the caller publish it over the last good one.
	if len(queries) > 0 && len(uids) == 0 {
		return nil, errors.Errorf("all %d search queries found nothing", len(queries))
	}

	return uids, nil
}

// searchOnce asks the catalog each query once, and sorts what comes back into
// the update IDs found, the queries the catalog holds nothing for, and the
// queries it did not answer.
func (opts options) searchOnce(client *utilhttp.Client, queries []string) ([]string, []string, []string, error) {
	header := make(http.Header)
	header.Add("Content-Type", "application/x-www-form-urlencoded")

	reqs := make([]*retryablehttp.Request, 0, len(queries))
	for _, query := range queries {
		req, err := utilhttp.NewRequest(http.MethodPost, fmt.Sprintf("%s/Search.aspx", opts.msucURL), utilhttp.WithRequestHeader(header), utilhttp.WithRequestBody([]byte(url.Values{"q": []string{query}}.Encode())))
		if err != nil {
			return nil, nil, nil, errors.Wrap(err, "new request")
		}
		reqs = append(reqs, req)
	}

	uidChan := make(chan []string, len(reqs))
	missChan := make(chan string, len(reqs))
	silentChan := make(chan string, len(reqs))

	// A search is answered either with result rows or, when the catalog holds
	// nothing for the query, with an explicit "We did not find any results"
	// line. A seed whose update has been expired out of the catalog is answered
	// that second way, and that is a normal miss. Neither of the two means the
	// query was never really answered -- which is how throttling arrives here:
	// HTTP 200, the usual page shell, and nothing inside it.
	if err := client.PipelineDo(reqs, opts.concurrency, opts.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		doc, err := goquery.NewDocumentFromReader(resp.Body)
		if err != nil {
			return errors.Wrap(err, "create new document from reader")
		}

		us, foundNothing, err := searchResults(doc)
		if err != nil {
			return errors.Wrap(err, "search results")
		}

		if len(us) == 0 {
			if foundNothing {
				missChan <- requestQuery(resp.Request)
			} else {
				silentChan <- requestQuery(resp.Request)
			}
		}

		uidChan <- us

		return nil
	}); err != nil {
		return nil, nil, nil, errors.Wrap(err, "pipeline do")
	}
	close(uidChan)
	close(missChan)
	close(silentChan)

	return slices.Concat(drain(uidChan)...), drain(missChan), drain(silentChan), nil
}

// searchResults reads the update IDs a search response lists and, where it
// lists none, whether the catalog answered that it holds nothing for the query.
func searchResults(doc *goquery.Document) ([]string, bool, error) {
	// The result container is part of the search page's shell, there whether or
	// not the search matched anything. A response without it is not the search
	// page -- the catalog serves its home page and Thanks.aspx with HTTP 200
	// too -- and nothing in one can be read the way this reads the search page.
	// Say so, rather than leaving it to be reported as a search the catalog
	// declined to answer: one is waited out, the other is a parser that needs
	// fixing.
	container := doc.Find("div#tableContainer")
	if container.Length() == 0 {
		return nil, false, errors.New("search response has no result container; this is not the page the parser expects")
	}

	// The table itself is only there when the search matched something.
	var uids []string
	container.ChildrenFiltered("table").Find("tr").Each(func(_ int, s *goquery.Selection) {
		val, exists := s.Attr("id")
		if !exists || val == "headerRow" {
			return
		}

		id, _, ok := strings.Cut(val, "_")
		if !ok {
			slog.Warn("unexpected id", slog.String("id", val))
			return
		}

		uids = append(uids, id)
	})
	if len(uids) > 0 {
		return uids, false, nil
	}

	return nil, doc.Find("#ctl00_catalogBody_noResultText").Length() > 0, nil
}

// joinSorted renders a collected list for a log line. The order a list comes
// out of a pipeline in is the order the responses landed in, so sorting is what
// lets one run's list be read against another's -- which is the whole of why
// these are named rather than counted.
func joinSorted(vs []string) string {
	return strings.Join(slices.Sorted(slices.Values(vs)), " ")
}

// drain collects everything a closed channel holds. Ordering is left to
// joinSorted: the crawl fills one of these per round, so only the whole set,
// at the end, is worth ordering.
func drain[T any](ch <-chan T) []T {
	var vs []T
	for v := range ch {
		vs = append(vs, v)
	}
	return vs
}

// afterColon reads one of the "<label>: <value>" rows an update page is laid
// out in, returning what follows the colon.
func afterColon(doc *goquery.Document, selector string) string {
	text := spaceless.Replace(doc.Find(selector).Text())

	_, v, ok := strings.Cut(text, ":")
	if !ok {
		slog.Warn("unexpected format", slog.String("selector", selector), slog.String("expected", "...:<value>"), slog.String("actual", text))
		return ""
	}

	return v
}

// requestQuery reads back the search term a request was built with.
func requestQuery(req *http.Request) string {
	return requestForm(req).Get("q")
}

// requestDialogUpdateID reads back the update a download dialog request asked
// about.
func requestDialogUpdateID(req *http.Request) string {
	var us []dialogUpdate
	if err := json.Unmarshal([]byte(requestForm(req).Get("updateIDs")), &us); err != nil || len(us) != 1 {
		return ""
	}
	return us[0].UpdateID
}

// requestForm reads back the form a request was posted with. It travels in the
// body rather than the URL, and the body a client hands to a response is spent,
// so take it from GetBody, which http.NewRequest leaves behind for a buffered
// body and retryablehttp reuses to rewind between attempts.
func requestForm(req *http.Request) url.Values {
	if req == nil || req.GetBody == nil {
		return nil
	}

	rc, err := req.GetBody()
	if err != nil {
		return nil
	}
	defer rc.Close()

	bs, err := io.ReadAll(rc)
	if err != nil {
		return nil
	}

	vs, err := url.ParseQuery(string(bs))
	if err != nil {
		return nil
	}

	return vs
}

// requestUpdateID recovers the update a crawl request set out for. The catalog
// answers some of them with a redirect, and by then the response carries the
// redirected request rather than the original, so walk back up the chain the
// client records until a URL still names the update.
func requestUpdateID(req *http.Request) string {
	for req != nil {
		if v := req.URL.Query().Get("updateid"); v != "" {
			return v
		}
		if req.Response == nil {
			return ""
		}
		req = req.Response.Request
	}
	return ""
}

func parseView(rd io.Reader, updateID string) (*Update, error) {
	if updateID == "" {
		return nil, errors.New("updateID is empty")
	}

	doc, err := goquery.NewDocumentFromReader(rd)
	if err != nil {
		return nil, errors.Wrap(err, "create new document from reader")
	}

	// Every field below is read out of an element the update page is built
	// from, and none of these reads can tell an element that is not there from
	// one holding an empty string. A page the catalog has rebuilt, or one that
	// is not an update page at all -- it answers its home page and Thanks.aspx
	// with HTTP 200 as well -- would parse into an Update of empty fields and
	// be written out as a good record. Anchor on the title, which every update
	// page carries, so a page this cannot read fails instead of being stored.
	title := doc.Find("span#ScopedViewHandler_titleText")
	if title.Length() == 0 {
		return nil, errors.New("update page has no title element; this is not the page the parser expects")
	}

	u := Update{UpdateID: updateID}

	u.Title = title.Text()
	u.LastModified = doc.Find("span#ScopedViewHandler_date").Text()
	u.Description = doc.Find("span#ScopedViewHandler_desc").Text()
	u.Architecture = afterColon(doc, "div#archDiv")
	u.Classification = afterColon(doc, "div#classificationDiv")
	u.SupportedProducts = afterColon(doc, "div#productsDiv")
	u.SupportedLanguages = afterColon(doc, "div#languagesDiv")
	u.SecurityBulliten = afterColon(doc, "div#securityBullitenDiv")
	u.MSRCSeverity = doc.Find("span#ScopedViewHandler_msrcSeverity").Text()
	u.KBArticle = afterColon(doc, "div#kbDiv")
	u.MoreInfo = afterColon(doc, "div#moreInfoDiv")
	u.SupportURL = afterColon(doc, "div#suportUrlDiv")

	doc.Find("div#supersededbyInfo > div > a").Each(func(_ int, s *goquery.Selection) {
		val, exists := s.Attr("href")
		if !exists {
			return
		}
		if !strings.HasPrefix(val, "ScopedViewInline.aspx?updateid=") {
			slog.Warn("unexpected href", slog.String("href", val))
			return
		}
		u.Supersededby = append(u.Supersededby, Supersededby{
			Title:    s.Text(),
			UpdateID: strings.TrimPrefix(val, "ScopedViewInline.aspx?updateid="),
		})
	})
	doc.Find("div#supersedesInfo > div").Each(func(_ int, s *goquery.Selection) {
		u.Supersedes = append(u.Supersedes, strings.TrimSpace(s.Text()))
	})

	u.RebootBehavior = doc.Find("span#ScopedViewHandler_rebootBehavior").Text()
	u.UserInput = doc.Find("span#ScopedViewHandler_userInput").Text()
	u.InstallationImpact = doc.Find("span#ScopedViewHandler_installationImpact").Text()
	u.Connectivity = doc.Find("span#ScopedViewHandler_connectivity").Text()
	u.UninstallNotes = afterColon(doc, "div#uninstallNotesDiv")
	u.UninstallSteps = afterColon(doc, "div#uninstallStepsDiv")

	return &u, nil
}
