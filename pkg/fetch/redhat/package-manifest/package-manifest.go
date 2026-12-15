package packagemanifest

import (
	"bytes"
	"cmp"
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/PuerkitoBio/goquery"
	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
)

// baseURL is where the pages are published: the page put in origin/ as
// <path>.html is the one at <baseURL><path>.
const baseURL = "https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/"

var (
	// pagePath is the path of a page under baseURL: a major release, then the
	// page, in segments that hold no dot.
	pagePath = regexp.MustCompile(`^[0-9]+(/[A-Za-z0-9_-]+)+$`)
)

type options struct {
	dir string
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

// Fetch writes the tables of the package manifest pages in origin/ under raw/
// in the output directory.
//
// docs.redhat.com answers 403 to a client it does not take for a browser, and
// its robots.txt disallows the single-page manifests of RHEL 8 and 9, so the
// pages are not fetched. They are saved from a browser by hand and put in
// origin/ as saved, each at the path of its URL under baseURL with ".html"
// added: RHEL 8 and 9 publish the manifest as one page,
// <major>/html-single/package_manifest/index, and RHEL 10 as a page for each
// repository, such as 10/plan-baseos. The tables are read from the <article>
// element of each page, which holds the text of the document and every table.
// Fetch never writes origin/, and rebuilds the rest of the output directory
// from it.
func Fetch(opts ...Option) error {
	options := &options{
		dir: filepath.Join(util.CacheDir(), "fetch", "redhat", "package-manifest"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	origin := filepath.Join(options.dir, "origin")
	pages, err := findPages(origin)
	if err != nil {
		return errors.Wrapf(err, "find pages in %s", origin)
	}
	if len(pages) == 0 {
		// Nothing can fetch the pages, so say what puts them there.
		return errors.Errorf("no page in %s. The pages are not fetched: save each page of the manifest from a browser, and put it in origin/ as saved, at the path of its URL under %s with \".html\" added, e.g. origin/10/plan-baseos.html for %s10/plan-baseos. Or copy origin/ from where the pages are kept, such as the raw repository. Then run the fetch again", origin, baseURL, baseURL)
	}

	// Every table is read before anything is written, so that a run that
	// fails leaves the tree as it was.
	var tables []table
	written := make(map[string]string) // the file a table is written to -> the page it is read from
	for _, p := range pages {
		slog.Info("Read RHEL Package Manifest", slog.String("version", p.major), slog.String("page", p.path))

		path := filepath.Join(origin, filepath.FromSlash(p.path))
		bs, err := os.ReadFile(path)
		if err != nil {
			return errors.Wrapf(err, "read %s", path)
		}

		article, err := parsePage(p.path, bs)
		if err != nil {
			return errors.Wrapf(err, "parse %s", path)
		}

		ts, err := readPage(p.major, article)
		if err != nil {
			return errors.Wrapf(err, "read RHEL %s package manifest. page: %s", p.major, p.path)
		}
		for _, t := range ts {
			// A second table of the same name would be written over the
			// first, as when a release's manifest moves to new pages and the
			// old page is kept.
			if prev, ok := written[t.name]; ok {
				return errors.Errorf("duplicate table. %s is in both %s and %s", t.name, prev, p.path)
			}
			written[t.name] = p.path
			tables = append(tables, t)
		}
	}

	// EnsureWritten below requires both kinds of table. A run without one is
	// failed here too, before anything is written, so that it also leaves the
	// tree as it was.
	var npackage, nmodule int
	for _, t := range tables {
		switch t.value.(type) {
		case PackageTable:
			npackage++
		case ModuleTable:
			nmodule++
		}
	}
	if npackage == 0 || nmodule == 0 {
		return errors.Errorf("unexpected tables. expected: %s, actual: %d package and %d module tables", "a package and a module table at least", npackage, nmodule)
	}

	// origin/ is the input, which no fetch can rebuild, so it is kept with
	// .git (WithKeep states the whole set). Everything else is rebuilt from
	// it.
	if err := util.RemoveAll(options.dir, util.WithKeep(".git", "origin")); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	if err := os.WriteFile(filepath.Join(options.dir, "README.md"), readme(pages), 0666); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "README.md"))
	}

	for _, t := range tables {
		path, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), t.name)
		if err != nil {
			return errors.Wrap(err, "join")
		}
		if err := util.Write(path, t.value); err != nil {
			return errors.Wrapf(err, "write %s", path)
		}
	}

	// The README is written whatever the fetch got, and origin/ is kept, so
	// the tables are what must be there: a page whose tables are no longer
	// recognized would otherwise leave only those.
	if err := util.EnsureWritten(options.dir, util.WithRequire(filepath.Join("raw", "package"), filepath.Join("raw", "module"))); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

// parsePage parses the page put in origin/ at path into its <article>
// element, which holds the text of the document and every table, after
// checking that path is the one the page's canonical link names: a page put
// anywhere else would be read as another page, and as one of another release
// when it is put under another. The page is parsed whole, so that the site
// around the document, such as a script that holds markup as text, is not
// taken for part of it.
func parsePage(path string, bs []byte) (*goquery.Selection, error) {
	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(bs))
	if err != nil {
		return nil, errors.Wrap(err, "parse html")
	}
	links := doc.Find(`link[rel="canonical"]`)
	if links.Length() != 1 {
		return nil, errors.Errorf("unexpected number of canonical links. expected: %d, actual: %d", 1, links.Length())
	}
	href, _ := links.Attr("href")
	u, err := url.Parse(href)
	if err != nil {
		return nil, errors.Wrapf(err, "parse %q", href)
	}
	// RHEL 10's pages name localhost as the host of their canonical link, so
	// only the path is read.
	rel, ok := strings.CutPrefix(u.Path, "/en/documentation/red_hat_enterprise_linux/")
	if !ok || !pagePath.MatchString(rel) {
		return nil, errors.Errorf("unexpected canonical link. expected: %s, actual: %q", fmt.Sprintf("%s<major>/<page>", baseURL), href)
	}
	if want := fmt.Sprintf("%s.html", rel); path != want {
		return nil, errors.Errorf("unexpected path of the page. expected: %q, actual: %q", fmt.Sprintf("origin/%s", want), fmt.Sprintf("origin/%s", path))
	}

	articles := doc.Find("article")
	if articles.Length() != 1 {
		return nil, errors.Errorf("unexpected number of article elements. expected: %d, actual: %d", 1, articles.Length())
	}

	return articles, nil
}

type page struct {
	major string // the first segment of path, which parsePage checks is the release of the page
	path  string // relative to origin/, slash-separated, e.g. 10/plan-baseos.html
}

// findPages lists the pages in origin/: every file there, at any depth, which
// has to be a .html file. Anything else fails, as a page saved under another
// name would not be read, and its tables would be missing without a word. No
// origin/ at all is no page; any other error, from the walk too, is returned.
func findPages(origin string) ([]page, error) {
	// A link is followed nowhere in origin/, nor as origin/ itself: the
	// cleanup keeps origin/ by its name, and would remove what it links to
	// when that is elsewhere under the output directory, once its pages
	// were read.
	switch fi, err := os.Lstat(origin); {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, errors.Wrapf(err, "lstat %s", origin)
	case fi.Mode()&fs.ModeSymlink != 0:
		return nil, errors.Errorf("unexpected origin/. expected: %s, actual: %s", "a directory", "a link")
	}

	var pages []page
	if err := filepath.WalkDir(origin, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() || filepath.Ext(path) != ".html" {
			return errors.Errorf("unexpected entry. expected: %s, actual: %q", "a page, as a .html file", path)
		}

		rel, err := filepath.Rel(origin, path)
		if err != nil {
			return errors.Wrapf(err, "rel %s", path)
		}
		major, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
		pages = append(pages, page{major: major, path: filepath.ToSlash(rel)})

		return nil
	}); err != nil {
		return nil, errors.Wrapf(err, "walk %s", origin)
	}
	slices.SortFunc(pages, comparePages)

	return pages, nil
}

// comparePages orders pages by release, 8, 9, 10 rather than 10, 8, 9 (of two
// numbers, the longer is greater), then as a walk of origin/ visits them.
func comparePages(a, b page) int {
	return cmp.Or(
		cmp.Compare(len(a.major), len(b.major)),
		strings.Compare(a.major, b.major),
		slices.Compare(strings.Split(a.path, "/"), strings.Split(b.path, "/")),
	)
}

// table is a table read from a page: the name of the file it is written to,
// relative to raw/ in the output directory, and what is written there.
type table struct {
	name  string
	value any
}

// readPage reads the tables in the <article> element of a page of the given
// major release.
func readPage(major string, article *goquery.Selection) ([]table, error) {
	// A page put in origin/ for its tables that holds none is not a page of
	// the manifest, such as the one that lists RHEL 10's repository pages.
	ss := article.Find("table")
	if ss.Length() == 0 {
		return nil, errors.New("no table found")
	}

	tables := make([]table, 0, ss.Length())
	for idx, s := range ss.EachIter() {
		name, value, err := readTable(major, s)
		if err != nil {
			return nil, errors.Wrapf(err, "read table. index: %d", idx)
		}
		tables = append(tables, table{name: name, value: value})
	}

	return tables, nil
}

func readme(pages []page) []byte {
	var b strings.Builder
	b.WriteString(`## Repository of Red Hat Package Manifest data accumulation

All the data in this repository are read from the following pages by Red Hat, Inc., each kept in origin/ at the path given.

`)
	for _, p := range pages {
		fmt.Fprintf(&b, "- %s%s (origin/%s)\n", baseURL, strings.TrimSuffix(p.path, ".html"), p.path)
	}
	b.WriteString(`
docs.redhat.com refuses automated clients, so the pages are saved from a browser by hand, and origin/ keeps each as saved. The tables in raw/package/ and raw/module/ are read from them.

To update the tables, save each page above again from a browser, in a private window so that nothing of your account is saved with it ("Save Page As", HTML only), and put it over the one at its path in origin/. Put a page that is new at the path of its URL with ".html" added, such as a page RHEL 10 adds for a repository (https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/10/plan-repositories lists them), and delete from origin/ a page Red Hat no longer publishes. Then run in this repository:

    vuls-data-update fetch redhat-package-manifest --dir .

It reads every page in origin/, and fails, writing nothing, on a page put at another path than its URL's, naming the path. Then commit origin/ with the tables it rebuilt, and push the repository where it is pulled from: a run elsewhere reads only the pages pushed.

### Copyright and License notice

Copyright © Red Hat, Inc.
The text of and illustrations in this document are licensed by Red Hat under a Creative Commons Attribution–Share Alike 3.0 Unported license ("CC-BY-SA"). An explanation of CC-BY-SA is available at http://creativecommons.org/licenses/by-sa/3.0/. In accordance with CC-BY-SA, if you distribute this document or an adaptation of it, you must provide the URL for the original version.
Red Hat, as the licensor of this document, waives the right to enforce, and agrees not to assert, Section 4d of CC-BY-SA to the fullest extent permitted by applicable law.

The pages in origin/ are the documents above, as saved from docs.redhat.com. Those of RHEL 8 and 9 carry their Legal Notice. For those of RHEL 10, see https://docs.redhat.com/en/legal-notice.
`)
	return []byte(b.String())
}

// readTable reads a table into the name of the file it is written to, relative
// to raw/ in the output directory, and what is written there.
func readTable(major string, s *goquery.Selection) (string, any, error) {
	ref, err := findReference(s)
	if err != nil {
		return "", nil, errors.Wrap(err, "find reference")
	}
	// The reference names the file the table is written to, in the
	// directory of its release.
	if ref == "" || strings.ContainsAny(ref, `/\`) {
		return "", nil, errors.Errorf("unexpected reference. expected: %s, actual: %q", "an id with no path separator", ref)
	}

	var headers []string
	s.Find("thead tr").Last().Find("th").Each(func(_ int, h *goquery.Selection) {
		headers = append(headers, h.Text())
	})
	if len(headers) == 0 {
		return "", nil, errors.New("no table header")
	}

	switch headers[0] {
	case "Package":
		var ps []Package
		for _, tr := range s.Find("tbody tr").EachIter() {
			cells := tr.Find("td")
			if cells.Length() != len(headers) {
				return "", nil, errors.Errorf("unexpected number of cells. expected: %d, actual: %d", len(headers), cells.Length())
			}

			var p Package
			for i, c := range cells.EachIter() {
				t := strings.TrimSpace(c.Text())
				switch headers[i] {
				case "Package":
					p.Package = t
				case "License":
					p.License = t
				case "Application Compatibility Level":
					p.CompatibilityLevel = t
				case fmt.Sprintf("RHEL %s Minor Release Version", major):
					p.MinorReleaseVersion = t
				default:
					return "", nil, errors.Errorf("unexpected header. type: package, header: %q", headers[i])
				}
			}

			if p.Package == "" {
				return "", nil, errors.Errorf("invalid package information. package: %+v", p)
			}
			ps = append(ps, p)
		}

		return filepath.Join("package", major, fmt.Sprintf("%s.json", ref)), PackageTable{
			Major:     major,
			Reference: ref,
			Type:      "package",
			Packages:  ps,
		}, nil
	case "Module":
		var ms []Module
		for _, tr := range s.Find("tbody tr").EachIter() {
			cells := tr.Find("td")
			if cells.Length() != len(headers) {
				return "", nil, errors.Errorf("unexpected number of cells. expected: %d, actual: %d", len(headers), cells.Length())
			}

			var m Module
			for i, c := range cells.EachIter() {
				t := strings.TrimSpace(c.Text())
				switch headers[i] {
				case "Module":
					m.Module = t
				case "Stream":
					m.Stream = t
				case "Packages":
					var ps []string
					for p := range strings.SplitSeq(t, ",") {
						if pp := strings.TrimSpace(p); pp != "" {
							ps = append(ps, pp)
						}
					}
					m.Packages = ps
				case "Application Compatibility Level":
					m.CompatibilityLevel = t
				default:
					return "", nil, errors.Errorf("unexpected header. type: module, header: %q", headers[i])
				}
			}

			if m.Module == "" || m.Stream == "" || len(m.Packages) == 0 {
				return "", nil, errors.Errorf("invalid module information. module: %+v", m)
			}
			ms = append(ms, m)
		}

		return filepath.Join("module", major, fmt.Sprintf("%s.json", ref)), ModuleTable{
			Major:     major,
			Type:      "module",
			Reference: ref,
			Modules:   ms,
		}, nil
	default:
		return "", nil, errors.Errorf("unexpected first header. expected: %q,  actual: %q", []string{"Package", "Module"}, headers[0])
	}
}

// findReference names a table by the id of the part of the page that holds
// it, such as "BaseOS-repository" or "CRB-modules".
func findReference(s *goquery.Selection) (string, error) {
	// The pages of RHEL 10 are built with DITA-OT, which gives the title of a
	// topic no anchor, but ids each header cell "<topic>__entry__<n>", or
	// "<topic>__<section>__entry__<n>" for a table in a section of the topic.
	// The id of the topic, or of the section, is the one the pages of RHEL 8
	// and 9 anchor the title of the same table to.
	if id, ok := s.Find("thead tr").Last().Find("th").First().Attr("id"); ok {
		if ref, _, ok := strings.Cut(id, "__entry__"); ok {
			if i := strings.LastIndex(ref, "__"); i >= 0 {
				ref = ref[i+len("__"):]
			}
			return ref, nil
		}
	}

	// The title is looked for before the table, up to the <article> element
	// that holds it: the site around the document is not part of it.
	title := func() *goquery.Selection {
		cur := s
		for cur.Length() > 0 && !cur.Is("article") {
			for _, p := range cur.PrevAll().EachIter() {
				if p.HasClass("title") {
					return p
				}
				hs := p.Find(".title")
				if hs.Length() > 0 {
					return hs.Last()
				}
			}
			cur = cur.Parent()
		}
		return nil
	}()
	if title == nil || title.Length() == 0 {
		return "", errors.New("no title found")
	}

	href, exists := title.Find("a").First().Attr("href")
	if !exists {
		return "", errors.Errorf("no anchor found. title: %+v", title)
	}

	// Only the fragment names the part: a saved page may write the anchor
	// out as a URL.
	_, ref, ok := strings.Cut(href, "#")
	if !ok {
		return "", errors.Errorf("unexpected anchor. expected: %s, actual: %q", "a link to a fragment", href)
	}

	return ref, nil
}
