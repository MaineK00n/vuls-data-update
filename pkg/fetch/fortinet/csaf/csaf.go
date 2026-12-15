package csaf

import (
	"encoding/json/v2"
	"encoding/xml"
	stderrors "errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"maps"
	"mime"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"
	"golang.org/x/sync/errgroup"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const (
	csafURL = "https://filestore.fortinet.com/fortiguard/psirt/%s"
	cvrfURL = "https://www.fortiguard.com/psirt/cvrf/%s"
)

type options struct {
	csafURL     string
	cvrfURL     string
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
		csafURL:     csafURL,
		cvrfURL:     cvrfURL,
		dir:         filepath.Join(util.CacheDir(), "fetch", "fortinet", "csaf"),
		retry:       3,
		concurrency: 3,
		wait:        1 * time.Second,
	}

	for _, o := range opts {
		o.apply(options)
	}

	// An argument is an advisory ID, optionally carrying the title to resolve it
	// by. A CSAF is named after its advisory's title, so an ID given on its own
	// costs a CVRF request to find out what that title is; one given with the
	// title goes straight to the file.
	given := make(map[string]string, len(args))
	for _, arg := range args {
		id, title, _ := strings.Cut(arg, "=")

		// Fortinet writes its advisory IDs in upper case and so does everything
		// keyed on one here: the file name, the list of names the title does not
		// yield, the check that the CSAF tracks the advisory asked for. Fold the
		// case once, so an ID typed in lower case is not told it tracks a
		// different advisory.
		id = strings.ToUpper(id)

		// Whether an advisory that resolves to nothing fails the run is read off
		// the year in its ID, so an ID mistyped after the year would come back as
		// a CSAF to look for. Check the whole ID before anything is fetched.
		if !advisoryID.MatchString(id) {
			return errors.Errorf("unexpected argument. expected: %q, actual: %q", "FG-IR-yy-n[=<title>]", arg)
		}

		// Two mentions of one advisory can disagree on the title, and nothing
		// here can tell which of them the caller meant. A caller assembling the
		// list from several sources -- as the full refresh does -- settles that
		// before it asks.
		if _, ok := given[id]; ok {
			return errors.Errorf("duplicate argument for the advisory %s", id)
		}
		given[id] = title
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	if err := options.fetch(given); err != nil {
		return errors.Wrap(err, "fetch")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

func (opts options) fetch(given map[string]string) error {
	slog.Info("Fetch Fortinet CSAF")

	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(opts.retry), utilhttp.WithClientHTTPClient(opts.httpClient))

	// Every advisory is asked for whatever the others do, and the error names
	// each one that failed, as PipelineDo does for a source's files. An
	// advisory from 2024 on that resolves to no CSAF fails the run as well:
	// each is a name to find by hand and to promote before the caller runs
	// again, so one run names them all. errs and missing hold each advisory's
	// outcome at its index, so the error lists them in the order of the IDs.
	ids := slices.Sorted(maps.Keys(given))
	errs := make([]error, len(ids))
	missing := make([]bool, len(ids))

	bar := progressbar.Default(int64(len(ids)))
	var g errgroup.Group
	g.SetLimit(opts.concurrency)
	for i, id := range ids {
		g.Go(func() error {
			defer func() {
				time.Sleep(opts.wait)
				_ = bar.Add(1)
			}()

			missing[i], errs[i] = opts.fetchOne(client, id, given[id])
			return errs[i]
		})
	}

	var es []error
	// Wait returns only the first failure, but a Group without a context runs
	// every advisory whatever the others do, so by now each one's error is in
	// errs.
	if err := g.Wait(); err != nil {
		failures := slices.DeleteFunc(errs, func(err error) bool { return err == nil })
		es = append(es, errors.Wrapf(stderrors.Join(failures...), "%d of %d advisories failed", len(failures), len(ids)))
	}
	var ms []string
	for i, m := range missing {
		if m {
			ms = append(ms, ids[i])
		}
	}
	if len(ms) > 0 {
		es = append(es, errors.Errorf("no CSAF found for %q, though every advisory numbered from 2024 on but those in noCSAF carries one. find the name each CSAF is published under, or list in noCSAF the advisories that carry none", ms))
	}
	if len(es) > 0 {
		return stderrors.Join(es...)
	}
	_ = bar.Close()

	return nil
}

// fetchOne fetches the advisory's CSAF and writes it. It reports whether the
// advisory is one from 2024 on that resolves to no CSAF.
func (opts options) fetchOne(client *utilhttp.Client, id, title string) (bool, error) {
	a, err := opts.fetchAdvisory(client, id, title)
	if err != nil {
		return false, errors.Wrapf(err, "fetch %s", id)
	}
	if a == nil {
		carries, err := carriesCSAF(id)
		if err != nil {
			return false, errors.Wrapf(err, "check whether %s carries a CSAF", id)
		}
		if !carries {
			slog.Warn("no CSAF found for the advisory. it either carries no CSAF or its CSAF has been renamed", "id", id)
			return false, nil
		}

		// The advisory carries a CSAF, so no file answering means the name is
		// wrong. A title given with the ID may be one the advisory has since
		// been renamed from, its CSAF moved to the name the new title yields:
		// the full refresh takes its titles from a copy of the CVRFs up to a
		// day old. The CVRF carries the current title, so ask it before taking
		// the advisory as missing. A title that slugs the same names the same
		// files, which have been asked for already.
		if title != "" {
			t, err := opts.fetchCVRFTitle(client, id)
			if err != nil {
				return false, errors.Wrapf(err, "fetch the cvrf title of %s", id)
			}
			if t != "" && slug(t) != slug(title) {
				a, err = opts.fetchByTitle(client, id, t)
				if err != nil {
					return false, errors.Wrapf(err, "fetch %s by its current title %q", id, t)
				}
			}
		}
		if a == nil {
			return true, nil
		}
	}

	if err := opts.write(*a); err != nil {
		return false, errors.Wrapf(err, "write %s", id)
	}

	return false, nil
}

// noCSAF holds the advisories numbered from 2024 on that carry no CSAF: the
// advisory page of each links none.
var noCSAF = map[string]struct{}{
	"FG-IR-25-501": {},
}

// carriesCSAF reports whether the advisory is one Fortinet publishes a CSAF
// for, so that no file answering to the names asked for means a name got wrong
// rather than an advisory without one.
//
// Fortinet published CVRF alone for years, and the CSAFs it added later reach
// back only in part: 134 of the 162 advisories numbered 2023 carry one, 79 of
// the 168 numbered 2022, and fewer before that. From 2024 on it publishes one
// for every advisory but a few, which noCSAF lists. Of the 459 numbered from
// 2024 on in the CVRF catalogue on 2026-12-14, 457 carry one, FG-IR-25-501 does
// not, and FG-IR-26-274 had yet to be asked for.
//
// A name got wrong is otherwise skipped as an advisory without a CSAF, with a
// warning nobody reads in a run that passes. Four of the 457 went that way,
// their CSAFs published under the names of earlier titles: FG-IR-25-667 went
// unfetched from the day the fetch began deriving names from titles, in
// September 2026.
func carriesCSAF(id string) (bool, error) {
	if _, ok := noCSAF[id]; ok {
		return false, nil
	}

	t, err := idYear(id)
	if err != nil {
		return false, errors.Wrap(err, "id year")
	}

	return t.Year() >= 2024, nil
}

// fetchAdvisory resolves the advisory's CSAF from its title, returning nil when
// no file answers to the name that title yields, nor to the one fallbackCSAF
// lists for the advisory.
//
// The title comes with the ID when the caller has one. Otherwise it comes from
// the CVRF over the wire, which carries the advisory's current title -- what
// names the CSAF after a rename, and all there is for an ID given on its own.
func (opts options) fetchAdvisory(client *utilhttp.Client, id, title string) (*CSAF, error) {
	// An ID that came without a title: the CVRF carries the current one, which
	// is what names the CSAF after a rename.
	if title == "" {
		t, err := opts.fetchCVRFTitle(client, id)
		if err != nil {
			return nil, errors.Wrap(err, "fetch cvrf title")
		}

		// The one empty title left is a 422: an ID the endpoint will not route,
		// which the nine FG-IR-0yy-nnn advisories are. They are real advisories
		// with no title to be had here, so nothing can name their CSAF and they
		// are skipped the way one whose name resolves to no file is.
		if t == "" {
			return nil, nil
		}

		title = t
	}

	a, err := opts.fetchByTitle(client, id, title)
	if err != nil {
		return nil, errors.Wrapf(err, "fetch by the title %q", title)
	}

	return a, nil
}

// fallbackCSAF holds the advisories whose CSAF is published under a name their
// ID and current title do not yield, keyed by ID to that name as the advisory
// page and the RSS feed's <csaf:link> give it. Two kinds of name end up here:
//
//   - The title alone. Fortinet appends the advisory ID to the name now and has
//     backfilled that form over the catalogue: of the 118 advisories that still
//     hold a title-only file, 117 answer to the name with the ID in it as well,
//     and FG-IR-21-173 is the one that does not.
//   - An earlier title. Fortinet usually renames the file when it retitles an
//     advisory, but not always. FG-IR-25-667 is titled "Request smuggling
//     attack in FortiOS" and published as
//     csaf_request-smuggling-attack-in-fortios-gui_fg-ir-25-667.json.
//
// The name the current title yields is asked for first, and the listed one only
// when that answers 404. Fortinet leaves an old file in place when it publishes
// under a new name, so were the listed name asked for first, a CSAF that came
// to be published under its current title would go on being read from the old
// file, and the data would stop at the old version without a warning. Asked for
// second, a listed name only adds one to try, and an entry gone stale is never
// reached.
//
// A title-only name is keyed on nothing but the title, and 28 titles in the
// catalogue are claimed by more than one advisory: csaf_os-command-injection.json
// is a single file, and five advisories share the title that names it. So no
// such name is built from a title; one is asked for only where it is listed, on
// behalf of the advisory that owns it.
var fallbackCSAF = map[string]string{
	"FG-IR-21-048": "csaf_authentication-bypass-in-fortiwan_fg-ir-21-048.json",
	"FG-IR-21-173": "csaf_buffer-overflow-in-tftp-client-library-of-cli.json",
	"FG-IR-24-535": "csaf_authentication-bypass-in-node-js-websocket-module_fg-ir-24-535.json",
	"FG-IR-25-667": "csaf_request-smuggling-attack-in-fortios-gui_fg-ir-25-667.json",
	"FG-IR-26-186": "csaf_php-core-rce-vulnerability-patches-cve-2026-109618-and-cve-2026-109619_fg-ir-26-186.json",
	"FG-IR-26-187": "csaf_multiple-node-js-cves_fg-ir-26-187.json",
}

func (opts options) fetchByTitle(client *utilhttp.Client, id, title string) (*CSAF, error) {
	// A CSAF is named after its advisory's title, so a title with nothing
	// alphanumeric in it names nothing at all. No title upstream is like that,
	// so one reaching here cannot resolve and did not come from an advisory.
	s := slug(title)
	if s == "" {
		return nil, errors.Errorf("no CSAF name can be derived from the title %q", title)
	}

	names := []string{fmt.Sprintf("csaf_%s_%s.json", s, strings.ToLower(id))}
	if n, ok := fallbackCSAF[id]; ok && n != names[0] {
		names = append(names, n)
	}

	for _, n := range names {
		a, err := opts.fetchCSAF(client, fmt.Sprintf(opts.csafURL, n))
		if err != nil {
			return nil, errors.Wrapf(err, "fetch %s", fmt.Sprintf(opts.csafURL, n))
		}
		if a == nil {
			continue
		}

		// Neither name settles whose CSAF answers to it: the derived one is
		// built, not read off upstream, and a listed one held when it was listed.
		// Confirm the file tracks the advisory that was asked for.
		if a.Document.Tracking.ID != id {
			return nil, errors.Errorf("unexpected advisory ID in %s. expected: %q, actual: %q", n, id, a.Document.Tracking.ID)
		}

		return a, nil
	}

	return nil, nil
}

func (opts options) fetchCSAF(client *utilhttp.Client, url string) (*CSAF, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, errors.Wrapf(err, "fetch %s", url)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		var a CSAF
		if err := json.UnmarshalRead(resp.Body, &a); err != nil {
			return nil, errors.Wrap(err, "decode json")
		}

		return &a, nil
	case http.StatusNotFound:
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, nil
	default:
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}
}

func (opts options) fetchCVRFTitle(client *utilhttp.Client, id string) (string, error) {
	resp, err := client.Get(fmt.Sprintf(opts.cvrfURL, id))
	if err != nil {
		return "", errors.Wrapf(err, "fetch %s", fmt.Sprintf(opts.cvrfURL, id))
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if err != nil {
			return "", errors.Wrapf(err, "parse media type %q", resp.Header.Get("Content-Type"))
		}
		if !slices.Contains([]string{"application/xml", "text/xml"}, mediaType) {
			_, _ = io.Copy(io.Discard, resp.Body)
			return "", errors.Errorf("unexpected media type %q", mediaType)
		}

		var a struct {
			DocumentTitle string `xml:"DocumentTitle"`
		}
		if err := xml.NewDecoder(resp.Body).Decode(&a); err != nil {
			return "", errors.Wrap(err, "decode xml")
		}

		// An ID Fortinet has no advisory for is answered with this same CVRF
		// skeleton and an empty title rather than a 404, so an empty title is not
		// an advisory that went untitled -- it is the ID naming nothing.
		if a.DocumentTitle == "" {
			return "", errors.New("no advisory under this ID. Fortinet answers an ID it does not have with an untitled CVRF")
		}

		return a.DocumentTitle, nil
	// Fortinet answers 422 for an ID it will not route, which the nine advisories
	// numbered FG-IR-0yy-nnn are -- it does not take their three digit year. They
	// are real advisories, so this is one to skip, not a run to fail.
	case http.StatusUnprocessableEntity:
		_, _ = io.Copy(io.Discard, resp.Body)
		return "", nil
	default:
		_, _ = io.Copy(io.Discard, resp.Body)
		return "", errors.Errorf("error response with status code %d", resp.StatusCode)
	}
}

func (opts options) write(a CSAF) error {
	t, err := idYear(a.Document.Tracking.ID)
	if err != nil {
		return errors.Wrap(err, "id year")
	}

	p, err := utilfilepath.Join(opts.dir, t.Format("2006"), fmt.Sprintf("%s.json", a.Document.Tracking.ID))
	if err != nil {
		return errors.Wrap(err, "join")
	}

	if err := util.Write(p, a); err != nil {
		return errors.Wrapf(err, "write %s", p)
	}

	return nil
}

// advisoryID is the form of a Fortinet advisory ID, FG-IR-yy-n, with its year
// captured. The nine advisories numbered before that form, of 2012 and 2013,
// carry the year in three digits: FG-IR-012-nnn and FG-IR-013-nnn.
var advisoryID = regexp.MustCompile(`^FG-IR-(\d{2}|01[23])-\d+$`)

// idYear reads the year an advisory is numbered in out of its ID.
func idYear(id string) (time.Time, error) {
	m := advisoryID.FindStringSubmatch(id)
	if m == nil {
		return time.Time{}, errors.Errorf("unexpected ID format. expected: %q, actual: %q", advisoryID.String(), id)
	}
	// Trim the legacy form alone, so a two digit year is never cut down to a
	// single digit that will not parse.
	y := m[1]
	if len(y) == 3 {
		y = strings.TrimPrefix(y, "0")
	}

	t, err := time.Parse("06", y)
	if err != nil {
		return time.Time{}, errors.Wrapf(err, "parse the year of %s", id)
	}

	return t, nil
}

var nonAlphanumeric = regexp.MustCompile(`[^a-z0-9]+`)

// slug reproduces the name Fortinet derives from an advisory's title. Titles
// reach here out of XML -- the CVRF, the RSS feed -- and Fortinet encodes them
// twice there, so one level of entities outlives the parse and has to come off
// before the name matches. FG-IR-22-355 is titled "Unpassworded remotely
// accessible Redis & MongoDB" and published as
// csaf_unpassworded-remotely-accessible-redis-mongodb_fg-ir-22-355.json, not
// the ...redis-amp-mongodb... the surviving &amp; would name.
//
// An apostrophe is dropped rather than breaking the word at it. FG-IR-22-381
// is titled "Policy-based NGFW SSL VPN mode doesn't filter accesses via
// Bookmarks" and published as
// csaf_policy-based-ngfw-ssl-vpn-mode-doesnt-filter-accesses-via-bookmarks_fg-ir-22-381.json,
// not ...doesn-t-filter...; one closing a word before a space ("Products'
// FortiCloud") names the same file either way.
func slug(title string) string {
	s := strings.ReplaceAll(strings.ToLower(html.UnescapeString(title)), "'", "")
	return strings.Trim(nonAlphanumeric.ReplaceAllString(s, "-"), "-")
}
