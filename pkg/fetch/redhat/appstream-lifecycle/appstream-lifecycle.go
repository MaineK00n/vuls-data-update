package appstreamlifecycle

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://access.redhat.com/support/policy/updates/"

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

func (d dirOption) apply(o *options) {
	o.dir = string(d)
}

func WithDir(dir string) Option {
	return dirOption(dir)
}

type retryOption int

func (r retryOption) apply(o *options) {
	o.retry = int(r)
}

func WithRetry(retry int) Option {
	return retryOption(retry)
}

func Fetch(opts ...Option) error {
	options := &options{
		baseURL: baseURL,
		dir:     filepath.Join(util.CacheDir(), "fetch", "redhat", "appstream-lifecycle"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch RHEL Application Streams Life Cycle")

	c := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))
	if err := options.extractAppStream(c); err != nil {
		return errors.Wrap(err, "extract appstream")
	}
	if err := options.extractRetiredRollingAppStream(c); err != nil {
		return errors.Wrap(err, "extract retired rolling appstream")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

func (opts options) extractAppStream(client *utilhttp.Client) error {
	u, err := url.JoinPath(opts.baseURL, "rhel-app-streams-life-cycle")
	if err != nil {
		return errors.Wrap(err, "join path")
	}

	resp, err := client.Get(u)
	if err != nil {
		return errors.Wrapf(err, "get document. URL: %s", u)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		return errors.Wrap(err, "parse html")
	}

	for i, tab := range doc.Find("table").EachIter() {
		title, err := findHeadingForTable(tab)
		if err != nil {
			return errors.Wrapf(err, "find heading. table index: %d", i)
		}

		ss, err := util.Split(title, " ", " ")
		if err != nil {
			return errors.Wrapf(err, "unexpected title. expected: %q, actual: %q", "RHEL <major> ...", title)
		}
		if ss[0] != "RHEL" {
			return errors.Errorf("unexpected title. expected: %q, actual: %q", "RHEL <major> ...", title)
		}
		if _, err := strconv.Atoi(ss[1]); err != nil {
			return errors.Wrapf(err, "unexpected title. expected: %q, actual: %q", "RHEL <major> ...", title)
		}

		var headers []string
		for _, th := range tab.Find("thead tr").Last().Find("th").EachIter() {
			if th.Text() == "" {
				return errors.Errorf("empty header. title: %s", title)
			}
			headers = append(headers, th.Text())
		}
		if len(headers) == 0 {
			return errors.Errorf("no headers found. title: %s", title)
		}

		switch ss[2] {
		case "Application Streams Release Life Cycle":
			ass, err := extractApplicationStreams(tab, headers)
			if err != nil {
				return errors.Wrapf(err, "extract %s", title)
			}

			p, err := utilfilepath.Join(filepath.Join(opts.dir, "raw"), "Application-Streams", fmt.Sprintf("%s.json", ss[1]))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, ApplicationStreamTable{Title: title, ApplicationStreams: ass}); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		case "Full Life Application Streams Release Life Cycle":
			ass, err := extractFullLifeApplicationStreams(tab, headers)
			if err != nil {
				return errors.Wrapf(err, "extract %s", title)
			}

			p, err := utilfilepath.Join(filepath.Join(opts.dir, "raw"), "Full-Life-Application-Streams", fmt.Sprintf("%s.json", ss[1]))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, FullLifeApplicationStreamTable{Title: title, ApplicationStreams: ass}); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		case "Rolling Application Streams Release Life Cycle":
			ass, err := extractRollingApplicationStreams(tab, headers, ss[1])
			if err != nil {
				return errors.Wrapf(err, "extract %s", title)
			}

			p, err := utilfilepath.Join(filepath.Join(opts.dir, "raw"), "Rolling-Application-Streams", fmt.Sprintf("%s.json", ss[1]))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, RollingApplicationStreamTable{Title: title, RollingApplicationStreams: ass}); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		case "Dependent Application Streams Release Life Cycle":
			ass, err := extractDependentApplicationStreams(tab, headers)
			if err != nil {
				return errors.Wrapf(err, "extract %s", title)
			}

			p, err := utilfilepath.Join(filepath.Join(opts.dir, "raw"), "Dependent-Application-Streams", fmt.Sprintf("%s.json", ss[1]))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, DependentApplicationStreamTable{Title: title, ApplicationStreams: ass}); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		default:
			return errors.Errorf("unexpected table type. expected: %q, actual: %q", []string{"RHEL <major> Application Streams Release Life Cycle", "RHEL <major> Full Life Application Streams Release Life Cycle", "RHEL <major> Rolling Application Streams Release Life Cycle", "RHEL <major> Dependent Application Streams Release Life Cycle"}, title)
		}
	}

	return nil
}

func findHeadingForTable(table *goquery.Selection) (string, error) {
	cur := table
	for cur.Length() > 0 {
		for _, s := range cur.PrevAll().EachIter() {
			if goquery.NodeName(s) == "h2" {
				text := strings.TrimSpace(s.Text())
				if text == "" {
					return "", errors.Errorf("empty heading text")
				}
				return text, nil
			}
		}
		cur = cur.Parent()
	}
	return "", errors.New("no heading found")
}

func extractApplicationStreams(table *goquery.Selection, headers []string) ([]ApplicationStream, error) {
	var rows []ApplicationStream
	for _, tr := range table.Find("tbody tr").EachIter() {
		cells := tr.Find("td")
		if cells.Length() != len(headers) {
			return nil, errors.Errorf("unexpected number of cells. expected: %d, actual: %d", len(headers), cells.Length())
		}

		var row ApplicationStream
		for i, c := range cells.EachIter() {
			switch headers[i] {
			case "Application Stream":
				row.ApplicationStream = c.Text()
			case "Release Date":
				row.ReleaseDate = c.Text()
			case "Retirement Date":
				row.RetirementDate = c.Text()
			case "Release":
				row.Release = c.Text()
			default:
				return nil, errors.Errorf("unexpected header. expected: %s, actual: %s", []string{"Application Stream", "Release Date", "Retirement Date", "Release"}, headers[i])
			}
		}
		if row.ApplicationStream == "" || row.ReleaseDate == "" || row.RetirementDate == "" || row.Release == "" {
			return nil, errors.Errorf("empty field in ApplicationStream. row: %+v", row)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func extractFullLifeApplicationStreams(table *goquery.Selection, headers []string) ([]FullLifeApplicationStream, error) {
	var rows []FullLifeApplicationStream
	for _, tr := range table.Find("tbody tr").EachIter() {
		cells := tr.Find("td")
		if cells.Length() != len(headers) {
			return nil, errors.Errorf("unexpected number of cells. expected: %d, actual: %d", len(headers), cells.Length())
		}

		var row FullLifeApplicationStream
		for i, c := range cells.EachIter() {
			switch headers[i] {
			case "Application Stream":
				row.ApplicationStream = c.Text()
			case "Release Date":
				row.ReleaseDate = c.Text()
			case "Release":
				row.Release = c.Text()
			default:
				return nil, errors.Errorf("unexpected header. expected: %s, actual: %s", []string{"Application Stream", "Release Date", "Release"}, headers[i])
			}
		}
		if row.ApplicationStream == "" || row.ReleaseDate == "" || row.Release == "" {
			return nil, errors.Errorf("empty field in FullLifeApplicationStream. row: %+v", row)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func extractRollingApplicationStreams(table *goquery.Selection, headers []string, major string) ([]RollingApplicationStream, error) {
	var rows []RollingApplicationStream
	for _, tr := range table.Find("tbody tr").EachIter() {
		cells := tr.Find("td")
		if major == "8" && cells.Length() == 1 {
			// RHEL 8 table has a note row, ignore it
			continue
		}

		if cells.Length() != len(headers) {
			return nil, errors.Errorf("unexpected number of cells. expected: %d, actual: %d", len(headers), cells.Length())
		}

		var row RollingApplicationStream
		for i, c := range cells.EachIter() {
			switch headers[i] {
			case "Rolling Application Stream":
				row.RollingApplicationStream = c.Text()
			case "Release Date":
				row.ReleaseDate = c.Text()
			case "Product Version":
				row.ProductVersion = c.Text()
			case "Previous Release":
				href, exists := c.Find("a").First().Attr("href")
				if !exists {
					return nil, errors.Errorf("no link found in Previous Release. td: %+v", c)
				}
				row.PreviousRelease = href
			default:
				return nil, errors.Errorf("unexpected header. expected: %s, actual: %s", []string{"Rolling Application Stream", "Release Date", "Product Version", "Previous Release"}, headers[i])
			}
		}
		if row.RollingApplicationStream == "" || row.ReleaseDate == "" || row.ProductVersion == "" || row.PreviousRelease == "" {
			return nil, errors.Errorf("empty field in RollingApplicationStream. row: %+v", row)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func extractDependentApplicationStreams(table *goquery.Selection, headers []string) ([]DependentApplicationStream, error) {
	var rows []DependentApplicationStream
	for _, tr := range table.Find("tbody tr").EachIter() {
		cells := tr.Find("td")
		if cells.Length() != len(headers) {
			return nil, errors.Errorf("unexpected number of cells. expected: %d, actual: %d", len(headers), cells.Length())
		}

		var row DependentApplicationStream
		for i, c := range cells.EachIter() {
			switch headers[i] {
			case "Application Stream":
				row.ApplicationStream = c.Text()
			default:
				return nil, errors.Errorf("unexpected header. expected: %s, actual: %s", []string{"Application Stream"}, headers[i])
			}
		}
		if row.ApplicationStream == "" {
			return nil, errors.Errorf("empty field in DependentApplicationStream. row: %+v", row)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (opts options) extractRetiredRollingAppStream(client *utilhttp.Client) error {
	u, err := url.JoinPath(opts.baseURL, "rhel-app-retired-rolling-streams")
	if err != nil {
		return errors.Wrap(err, "join path")
	}

	resp, err := client.Get(u)
	if err != nil {
		return errors.Wrapf(err, "get document. URL: %s", u)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		return errors.Wrap(err, "parse html")
	}

	for i, tab := range doc.Find("table").EachIter() {
		title, err := findHeadingForTable(tab)
		if err != nil {
			return errors.Wrapf(err, "find heading. table index: %d", i)
		}

		ss, err := util.Split(title, " ", " ")
		if err != nil {
			return errors.Wrapf(err, "unexpected title. expected: %q, actual: %q", "RHEL <major> Retired Rolling Application Streams", title)
		}
		if ss[0] != "RHEL" {
			return errors.Errorf("unexpected title. expected: %q, actual: %q", "RHEL <major> Retired Rolling Application Streams", title)
		}
		if _, err := strconv.Atoi(ss[1]); err != nil {
			return errors.Wrapf(err, "unexpected title. expected: %q, actual: %q", "RHEL <major> Retired Rolling Application Streams", title)
		}

		var headers []string
		for _, th := range tab.Find("thead tr").Last().Find("th").EachIter() {
			if th.Text() == "" {
				return errors.Errorf("empty header. title: %s", title)
			}
			headers = append(headers, th.Text())
		}
		if len(headers) == 0 {
			return errors.Errorf("no headers found. title: %s", title)
		}

		switch ss[2] {
		case "Retired Rolling Application Streams":
			ass, err := extractRetiredRollingApplicationStreams(tab, headers)
			if err != nil {
				return errors.Wrapf(err, "extract %s", title)
			}

			p, err := utilfilepath.Join(filepath.Join(opts.dir, "raw"), "Retired-Rolling-Application-Streams", fmt.Sprintf("%s.json", ss[1]))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, RetiredRollingApplicationStreamTable{Title: title, RollingApplicationStreams: ass}); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		default:
			return errors.Errorf("unexpected table type. expected: %q, actual: %q", []string{"RHEL <major> Retired Rolling Application Streams"}, title)
		}
	}

	return nil
}

func extractRetiredRollingApplicationStreams(table *goquery.Selection, headers []string) ([]RetiredRollingApplicationStream, error) {
	var rows []RetiredRollingApplicationStream

	trs := table.Find("tbody tr")
	for i, tr := range trs.EachIter() {
		cells := tr.Find("td")

		if i == trs.Length()-1 && cells.Length() == 1 {
			// table has a note row, ignore it
			continue
		}

		if cells.Length() != len(headers) {
			return nil, errors.Errorf("unexpected number of cells. expected: %d, actual: %d", len(headers), cells.Length())
		}

		var row RetiredRollingApplicationStream
		for i, c := range cells.EachIter() {
			switch headers[i] {
			case "Rolling Application Stream":
				row.RollingApplicationStream = c.Text()
			case "Product Version":
				row.ProductVersion = c.Text()
			case "Release Date":
				row.ReleaseDate = c.Text()
			case "Maintenance Support Ended":
				row.MaintenanceSupportEnded = c.Text()
			default:
				return nil, errors.Errorf("unexpected header. expected: %s, actual: %s", []string{"Rolling Application Stream", "Product Version", "Release Date", "Maintenance Support Ended"}, headers[i])
			}
		}
		if row.RollingApplicationStream == "" || row.ProductVersion == "" || row.ReleaseDate == "" || row.MaintenanceSupportEnded == "" {
			return nil, errors.Errorf("empty field in RetiredRollingApplicationStream. row: %+v", row)
		}
		rows = append(rows, row)
	}

	return rows, nil
}
