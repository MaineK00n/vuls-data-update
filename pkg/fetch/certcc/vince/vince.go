// Package vince fetches the vulnerability notes CERT/CC publishes through the
// public API of VINCE, its Vulnerability Information and Coordination
// Environment (https://kb.cert.org/vuls/api/, routed in vincepub/urls.py of
// https://github.com/CERTCC/VINCE). The API takes no authentication.
//
// The API lists notes only by the month they were first published, in UTC, so
// every month from the first notes in January 2000 up to the current one is
// listed. A listing holds the notes whole, and each note then takes the
// per-note endpoints that hold the rest. Which ones depends on its kind:
//
//   - A note written in VINCE (VUReport.VulNote set) takes /{id}/vuls/,
//     /{id}/vendors/ and /{id}/vendors/vuls/.
//   - A note from before VINCE takes /{id}/vendors/ only, which serves vendor
//     records of its own form. Its /{id}/vuls/ is made up from the cveids of
//     the note, with an NVD URL for each description, and its
//     /{id}/vendors/vuls/ serves the same records as /{id}/vendors/.
//
// The API answers a request it fails on, with a 500 or a 429 say, as it
// answers one for a note that does not exist: with HTTP 200 and
// {"error": "..."}. Every endpoint used answers with a JSON array otherwise,
// so a 200 with any other body is asked for again, as a failed request is,
// and fails the fetch once the retries run out. So does a note withdrawn after
// it is listed and before its parts are answered, which the next run no longer
// lists. /{id}/csaf/ is not used: it
// makes up the product IDs anew with uuid1() on every request.
//
// Each note is written to VU#<idnumber>.json at the top of the output.
package vince

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://kb.cert.org/vuls/api/"

// firstYear is the year of the first notes: /{year}/summary/ lists none for
// any year before it.
const firstYear = 2000

// maxQuotedBody is how many bytes, at most, of a body that is not a JSON array
// are logged and quoted in an error.
const maxQuotedBody = 512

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
		dir:         filepath.Join(util.CacheDir(), "fetch", "certcc", "vince"),
		retry:       3,
		concurrency: 5,
		wait:        1 * time.Second,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch CERT/CC VINCE Vulnerability Notes")
	if err := options.fetch(); err != nil {
		return errors.Wrap(err, "fetch")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

func (o options) fetch() error {
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(o.retry), utilhttp.WithClientHTTPClient(utilhttp.BufferBody(o.httpClient)), utilhttp.WithClientCheckRetry(checkRetry))

	reports, err := o.list(client)
	if err != nil {
		return errors.Wrap(err, "list notes")
	}

	if err := o.complete(client, reports); err != nil {
		return errors.Wrap(err, "complete notes")
	}

	return nil
}

// list returns the notes first published in each month from January of
// firstYear to the current one, keyed by idnumber.
func (o options) list(client *utilhttp.Client) (map[string]VUReport, error) {
	now := time.Now().UTC()
	us := make([]string, 0, (now.Year()-firstYear)*12+int(now.Month()))
	for t := time.Date(firstYear, time.January, 1, 0, 0, 0, 0, time.UTC); !t.After(now); t = t.AddDate(0, 1, 0) {
		u, err := url.JoinPath(o.baseURL, fmt.Sprintf("%d/%d/", t.Year(), t.Month()))
		if err != nil {
			return nil, errors.Wrap(err, "url join")
		}
		us = append(us, u)
	}

	var mu sync.Mutex
	reports := make(map[string]VUReport)
	if err := client.PipelineGet(us, o.concurrency, o.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		// The API makes no redirect, and one would answer for another month
		// than the one asked for.
		if resp.Request.Response != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("unexpected redirect. expected: %s, actual: %q", "the url requested", resp.Request.URL)
		}

		bs, err := io.ReadAll(resp.Body)
		if err != nil {
			return errors.Wrap(err, "read body")
		}

		var rs []VUReport
		if err := json.Unmarshal(bs, &rs); err != nil {
			return errors.Wrap(err, "decode json")
		}

		mu.Lock()
		defer mu.Unlock()

		for _, r := range rs {
			if err := checkID(r); err != nil {
				return errors.Wrap(err, "check id")
			}
			if _, ok := reports[r.IDNumber]; ok {
				return errors.Errorf("unexpected duplicate note. %s is listed more than once", r.VUID)
			}
			reports[r.IDNumber] = r
		}

		return nil
	}); err != nil {
		return nil, errors.Wrap(err, "pipeline get")
	}

	return reports, nil
}

// part is a per-note endpoint, the member of VulnerabilityNote it fills, and
// the check of what it filled.
type part struct {
	path   string
	decode func(bs []byte, n *VulnerabilityNote) error
	// check checks that each record decode filled is of the note asked for,
	// which the record names by its idnumber: one of another note would be
	// written into this one. It is nil for /{id}/vendors/vuls/, whose records
	// name no note and are tied to the note by its vuls when it is extracted.
	check func(n VulnerabilityNote) error
}

var (
	vuls = part{
		path:   "vuls/",
		decode: func(bs []byte, n *VulnerabilityNote) error { return json.Unmarshal(bs, &n.Vuls) },
		check: func(n VulnerabilityNote) error {
			for _, v := range n.Vuls {
				if v.Note != n.Note.IDNumber {
					return errors.Errorf("unexpected note of a vul. expected: %q, actual: %q", n.Note.IDNumber, v.Note)
				}
			}
			return nil
		},
	}
	vendors = part{
		path:   "vendors/",
		decode: func(bs []byte, n *VulnerabilityNote) error { return json.Unmarshal(bs, &n.Vendors) },
		check: func(n VulnerabilityNote) error {
			for _, v := range n.Vendors {
				if v.Note != n.Note.IDNumber {
					return errors.Errorf("unexpected note of a vendor. expected: %q, actual: %q", n.Note.IDNumber, v.Note)
				}
			}
			return nil
		},
	}
	vendorVuls = part{
		path:   "vendors/vuls/",
		decode: func(bs []byte, n *VulnerabilityNote) error { return json.Unmarshal(bs, &n.VendorVuls) },
	}
	vendorRecords = part{
		path:   "vendors/",
		decode: func(bs []byte, n *VulnerabilityNote) error { return json.Unmarshal(bs, &n.VendorRecords) },
		check: func(n VulnerabilityNote) error {
			for _, r := range n.VendorRecords {
				if r.IDNumber != n.Note.IDNumber {
					return errors.Errorf("unexpected idnumber of a vendor record. expected: %q, actual: %q", n.Note.IDNumber, r.IDNumber)
				}
			}
			return nil
		},
	}
)

// parts returns the per-note endpoints a note takes, by its kind.
func parts(r VUReport) []part {
	if r.VulNote == nil {
		return []part{vendorRecords}
	}
	return []part{vuls, vendors, vendorVuls}
}

// complete fetches the per-note endpoints of each note and writes the note
// once all of them have arrived, so that only the notes still waiting for a
// part are held in memory.
func (o options) complete(client *utilhttp.Client, reports map[string]VUReport) error {
	type pendingNote struct {
		note VulnerabilityNote
		left int
	}
	type request struct {
		id   string
		part part
	}

	pending := make(map[string]*pendingNote, len(reports))
	requests := make(map[string]request)
	for id, r := range reports {
		ps := parts(r)
		pending[id] = &pendingNote{note: VulnerabilityNote{Note: r}, left: len(ps)}
		for _, p := range ps {
			u, err := url.JoinPath(o.baseURL, id, p.path)
			if err != nil {
				return errors.Wrap(err, "url join")
			}
			requests[u] = request{id: id, part: p}
		}
	}
	// Sorted, the parts of a note are asked for one after another, so a note
	// waits for the rest of its parts only briefly.
	us := slices.Sorted(maps.Keys(requests))

	var mu sync.Mutex
	if err := client.PipelineGet(us, o.concurrency, o.wait, false, func(resp *http.Response) error {
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("error response with status code %d", resp.StatusCode)
		}

		// A request is traced by the URL it asked for, so a redirect, which
		// the API does not make, fails here: one to another part asked for
		// would be taken for that part.
		if resp.Request.Response != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("unexpected redirect. expected: %s, actual: %q", "the url requested", resp.Request.URL)
		}
		req, ok := requests[resp.Request.URL.String()]
		if !ok {
			_, _ = io.Copy(io.Discard, resp.Body)
			return errors.Errorf("unexpected url. expected: %s, actual: %q", "a url of a per-note endpoint requested", resp.Request.URL)
		}

		bs, err := io.ReadAll(resp.Body)
		if err != nil {
			return errors.Wrap(err, "read body")
		}

		// done says whether this was the last part the note waited for, and
		// n is then the note, which nothing else holds any more.
		n, done, err := func() (VulnerabilityNote, bool, error) {
			mu.Lock()
			defer mu.Unlock()

			p, ok := pending[req.id]
			if !ok {
				return VulnerabilityNote{}, false, errors.Errorf("unexpected note. expected: %s, actual: %q", "a note waiting for a part", req.id)
			}
			if err := req.part.decode(bs, &p.note); err != nil {
				return VulnerabilityNote{}, false, errors.Wrap(err, "decode")
			}
			// Only what this part filled is checked, so that a failure names
			// the part at fault, and the parts after it do not fail on it too.
			if req.part.check != nil {
				if err := req.part.check(p.note); err != nil {
					return VulnerabilityNote{}, false, errors.Wrap(err, "check note")
				}
			}
			p.left--
			if p.left > 0 {
				return VulnerabilityNote{}, false, nil
			}
			delete(pending, req.id)
			return p.note, true, nil
		}()
		if err != nil {
			return errors.Wrapf(err, "complete %s", req.id)
		}
		if !done {
			return nil
		}

		if err := o.write(n); err != nil {
			return errors.Wrapf(err, "write %s", n.Note.VUID)
		}

		return nil
	}); err != nil {
		return errors.Wrap(err, "pipeline get")
	}

	if len(pending) > 0 {
		return errors.Errorf("unexpected incomplete notes. expected: %d, actual: %d", 0, len(pending))
	}

	return nil
}

func (o options) write(n VulnerabilityNote) error {
	n.sort()

	p, err := utilfilepath.Join(o.dir, fmt.Sprintf("%s.json", n.Note.VUID))
	if err != nil {
		return errors.Wrap(err, "join")
	}

	if err := util.Write(p, n); err != nil {
		return errors.Wrapf(err, "write %s", p)
	}

	return nil
}

// checkRetry retries what retryablehttp's ErrorPropagatedRetryPolicy retries,
// and a 200 whose body is not a whole JSON array, which every endpoint used
// answers with. The API answers a request it fails on with HTTP 200 and an
// error object (see finalize_response of PublicAPIView in vincepub/views.py):
// a month, and a note just listed, exist, so that is a failure to ask again
// about. A body of null is asked for again too, as it would decode as a list
// with nothing in it: a month without its notes, or a note without a part.
//
// What the API answered is logged as a warning each time, so that it is on
// record even when asking again gets the list, and quoted in the error when the
// retries run out. Either way, at most maxQuotedBody bytes of it.
func checkRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if shouldRetry, err := retryablehttp.ErrorPropagatedRetryPolicy(ctx, resp, err); shouldRetry || err != nil {
		return shouldRetry, errors.Wrap(err, "retry policy")
	}
	// A status the policy did not retry above is left to the continuation,
	// which fails on it.
	if resp.StatusCode != http.StatusOK {
		return false, nil
	}

	// BufferBody has read the body whole within the round trip. It is put back
	// for the continuation.
	bs, err := io.ReadAll(resp.Body)
	if err != nil {
		return true, errors.Wrap(err, "read response body")
	}
	if err := resp.Body.Close(); err != nil {
		return true, errors.Wrap(err, "close response body")
	}
	resp.Body = io.NopCloser(bytes.NewReader(bs))

	// The body is looked at as it came, as the continuation decodes it, so a
	// body let through here is one that decodes there.
	if v := jsontext.Value(bs); v.Kind() == '[' && v.IsValid() {
		return false, nil
	}

	// http.Transport sets the request a response answers, but a RoundTripper
	// of another kind need not.
	var u string
	if resp.Request != nil {
		u = resp.Request.URL.Redacted()
	}
	quoted := bs[:min(len(bs), maxQuotedBody)]
	slog.Warn("VINCE answered with a body that is not a JSON array",
		slog.String("url", u),
		slog.Int("length", len(bs)),
		slog.String("body", string(quoted)),
	)
	return true, errors.Errorf("unexpected response body. expected: %q, actual: %q (the first %d of %d bytes)", "a JSON array", quoted, len(quoted), len(bs))
}

// checkID checks that a note is VU#<idnumber>, with an idnumber of digits
// only: the per-note endpoints are asked for by the idnumber, and the note is
// written under its vuid. Every note published by 2026 is of that form, so
// another form is a change in the API to look into, not a note to skip.
func checkID(r VUReport) error {
	if r.IDNumber == "" || strings.ContainsFunc(r.IDNumber, func(c rune) bool { return c < '0' || c > '9' }) {
		return errors.Errorf("unexpected idnumber. expected: %q, actual: %q", "<digits>", r.IDNumber)
	}
	if want := fmt.Sprintf("VU#%s", r.IDNumber); r.VUID != want {
		return errors.Errorf("unexpected vuid. expected: %q, actual: %q", want, r.VUID)
	}
	return nil
}
