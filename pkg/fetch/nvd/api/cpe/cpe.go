package cpe

import (
	"encoding/json/v2"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/knqyf263/go-cpe/common"
	"github.com/knqyf263/go-cpe/naming"
	"github.com/pkg/errors"

	nvdutil "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/api/util"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const (
	// API reference page: https://nvd.nist.gov/developers/products
	apiURL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"

	// resultsPerPage must be <= 10,000, this implementation almost uses the max value
	resultsPerPageMax = 10_000
)

// phantomSlots are positions in the full CPE listing, each [start, end) of
// startIndex, that NVD counts in totalResults but serves on no page, not even
// asked for one at a time. Five appeared among the CPEs created on 2026-11-30,
// between cpe:2.3:a:adobe:c2patool:0.29.0 (16:44:49) and
// cpe:2.3:a:adobe:after_effects:26.3 (17:59:33), and the page that holds them
// has come five short ever since.
//
// It is a stopgap until NVD serves or drops them: a page that holds them and
// comes full fails the fetch, so the entry is removed rather than left behind.
// The check is in effect per page. The listing is in order of creation, so a
// CPE removed before the slots moves them back by one, which changes nothing
// unless it carries one across the start of a page; that page then fails as a
// short page does. They apply to the full listing only, since a lastMod window
// numbers its CPEs differently.
var phantomSlots = [][2]int{{1884784, 1884789}}

// phantomsIn counts the phantomSlots among the n positions from start.
func phantomsIn(start, n int) int {
	var c int
	for _, s := range phantomSlots {
		c += max(0, min(s[1], start+n)-max(s[0], start))
	}
	return c
}

type options struct {
	baseURL          string
	dir              string
	retry            int
	retryWaitMin     time.Duration
	retryWaitMax     time.Duration
	concurrency      int
	wait             time.Duration
	lastModStartDate *time.Time
	lastModEndDate   *time.Time
	apiKey           string

	// test purpose only

	// resultsPerPage is only ever set by WithResultsPerPage, which lives in export_test.go
	// and is therefore absent from the production build.
	resultsPerPage int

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

type retryWaitMinOption time.Duration

func (w retryWaitMinOption) apply(opts *options) {
	opts.retryWaitMin = time.Duration(w)
}

func WithRetryWaitMin(wait time.Duration) Option {
	return retryWaitMinOption(wait)
}

type retryWaitMaxOption time.Duration

func (w retryWaitMaxOption) apply(opts *options) {
	opts.retryWaitMax = time.Duration(w)
}

func WithRetryWaitMax(wait time.Duration) Option {
	return retryWaitMaxOption(wait)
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

type lastModStartDateOption struct {
	Date *time.Time
}

func (d lastModStartDateOption) apply(opts *options) {
	opts.lastModStartDate = d.Date
}

func WithLastModStartDate(lastModStartDate *time.Time) Option {
	return lastModStartDateOption{Date: lastModStartDate}
}

type lastModEndDateOption struct {
	Date *time.Time
}

func (d lastModEndDateOption) apply(opts *options) {
	opts.lastModEndDate = d.Date
}

func WithLastModEndDate(lastModEndDate *time.Time) Option {
	return lastModEndDateOption{Date: lastModEndDate}
}

type apiKeyOption string

func (a apiKeyOption) apply(opts *options) {
	opts.apiKey = string(a)
}

func WithAPIKey(apiKey string) Option {
	return apiKeyOption(apiKey)
}

func Fetch(opts ...Option) error {
	options := &options{
		baseURL:        apiURL,
		apiKey:         "",
		dir:            filepath.Join(util.CacheDir(), "fetch", "nvd", "api", "cpe"),
		retry:          20,
		retryWaitMin:   6 * time.Second,
		retryWaitMax:   30 * time.Second,
		concurrency:    1,
		wait:           6 * time.Second,
		resultsPerPage: resultsPerPageMax,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch NVD CPE API", slog.String("dir", options.dir))

	c := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient), utilhttp.WithClientRetryWaitMin(options.retryWaitMin), utilhttp.WithClientRetryWaitMax(options.retryWaitMax), utilhttp.WithClientCheckRetry(nvdutil.CheckRetry), utilhttp.WithClientBackoff(nvdutil.Backoff))

	h := make(http.Header)
	if options.apiKey != "" {
		h.Add("apiKey", options.apiKey)
	}
	headerOption := utilhttp.WithRequestHeader(h)

	// Preliminary API call to get totalResults.
	// Use 1 as resultsPerPage to save time.
	u, err := nvdutil.FullURL(options.baseURL, 0, 1, options.lastModStartDate, options.lastModEndDate)
	if err != nil {
		return errors.Wrap(err, "full URL")
	}

	resp, err := c.Get(u, headerOption)
	if err != nil {
		return errors.Wrap(err, "preliminary API call")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var preliminary api20
	if err := json.UnmarshalRead(resp.Body, &preliminary); err != nil {
		return errors.Wrap(err, "decode json")
	}

	totalResults := preliminary.TotalResults
	preciselyPaged := (totalResults % options.resultsPerPage) == 0
	pages := totalResults / options.resultsPerPage
	if !preciselyPaged {
		pages++
	}

	// Actual API calls
	us := make([]string, 0, pages)
	for startIndex := 0; startIndex < totalResults; startIndex += options.resultsPerPage {
		url, err := nvdutil.FullURL(options.baseURL, startIndex, options.resultsPerPage, options.lastModStartDate, options.lastModEndDate)
		if err != nil {
			return errors.Wrap(err, "full URL")
		}
		us = append(us, url)
	}

	if err := c.PipelineGet(us, options.concurrency, options.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		var response api20
		if err := json.UnmarshalRead(resp.Body, &response); err != nil {
			return errors.Wrap(err, "decode json")
		}

		// Sanity check:
		// NVD's API document does not say that response item counts are equal to
		// request's resultsPerPage (in non-final pages).
		// If we don't check the counts, we may have incomplete results.
		actualResults := len(response.Products)
		finalStartIndex := options.resultsPerPage * (pages - 1)
		served := min(options.resultsPerPage, response.TotalResults-response.StartIndex)
		if phantoms := phantomsIn(response.StartIndex, served); phantoms > 0 && options.lastModStartDate == nil && options.lastModEndDate == nil {
			// The page holds phantomSlots, so it comes as many short. What it
			// serves is counted from its own totalResults, which takes in
			// what was added since the first call; a page is taken to agree
			// with its own totalResults, as every one probed has.
			switch actualResults {
			case served - phantoms:
			case served:
				return errors.Errorf("startIndex %d served all %d results, the phantom slots among them included; remove them from phantomSlots", response.StartIndex, served)
			default:
				return errors.Errorf("unexpected results at startIndex: %d, expected: %d (%d, less phantom slots: %d) actual: %d", response.StartIndex, served-phantoms, served, phantoms, actualResults)
			}
		} else if response.StartIndex == finalStartIndex && !preciselyPaged {
			// Allow the last page have more than expected results,
			// because item may be added in the middle of command execution.
			expectedResults := totalResults % options.resultsPerPage
			if actualResults < expectedResults {
				return errors.Errorf("unexpected results at last page, startIndex: %d, expected: %d actual: %d", response.StartIndex, expectedResults, actualResults)
			}
		} else {
			// Non-final page or fully-populated final page, should have max count.
			if actualResults != options.resultsPerPage {
				return errors.Errorf("unexpected results at startIndex: %d, expected: %d actual: %d", response.StartIndex, options.resultsPerPage, actualResults)
			}
		}

		dv := hash32([]byte("vendor:product"))

		for _, p := range response.Products {
			d := dv

			wfn, err := naming.UnbindFS(p.CPE.Name)
			if err == nil {
				d = hash32(fmt.Appendf(nil, "%s:%s", wfn.GetString(common.AttributeVendor), wfn.GetString(common.AttributeProduct)))
			}

			dst, err := utilfilepath.Join(options.dir, fmt.Sprintf("%x", d), fmt.Sprintf("%s.json", p.CPE.NameID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(dst, p.CPE); err != nil {
				return errors.Wrapf(err, "write %s", dst)
			}
		}
		return nil
	}, headerOption); err != nil {
		return errors.Wrap(err, "pipeline get")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

func hash32(message []byte) uint32 {
	h := fnv.New32()
	h.Write(message)
	return h.Sum32()
}
