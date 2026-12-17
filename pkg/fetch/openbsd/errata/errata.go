// Package errata fetches the OpenBSD errata: the patches each release has
// shipped, from the patch tree on ftp.openbsd.org, and the errata page of each
// release on www.openbsd.org.
//
// The two are one source because neither is whole without the other. The
// patch tree holds every patch as it was published, signed and with the
// instructions for applying it, but from 5.6 on it files all of them under
// common/: it no longer says which architectures a patch is for -- 8.0's
// 003_aesgmac is for amd64 and octeon only -- nor whether it is a security fix
// or a reliability fix. The errata pages say both.
//
// Fetch stores what it gets as served, under <dir>/origin, and reads nothing
// out of it; that is extract's job.
//
//   - origin/patches/<release>/: the files of <release>.tar.gz, the archive the
//     tree offers of each release, at the paths they have in it. One archive
//     per release takes one request, where the tree takes one per file. Left
//     out are the binaries five releases up to 2.9 shipped beside their
//     patches -- kernels, install images, archives of X and terminfo files --
//     which are no patch and no text. A binary in any other release fails the
//     fetch.
//   - origin/errata/: each page errata.html links, errata20.html to the newest.
//
// Nothing derived from the responses is recorded -- no fetch time, no ETag, nor
// the timestamp file beside the archives, which holds a time and no erratum --
// so a run that finds nothing new leaves the tree as it was.
package errata

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"log/slog"
	"net/http"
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
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const (
	patchesURL = "https://ftp.openbsd.org/pub/OpenBSD/patches/"
	siteURL    = "https://www.openbsd.org/"
)

var (
	// archivePattern is a release's archive as the patch tree's index links
	// it, capturing the release: "8.0.tar.gz".
	archivePattern = regexp.MustCompile(`^([0-9]+\.[0-9]+)\.tar\.gz$`)

	// releaseDirPattern is a release's directory as the patch tree's index
	// links it, capturing the release: "8.0/".
	releaseDirPattern = regexp.MustCompile(`^([0-9]+\.[0-9]+)/$`)

	// pagePattern is a release's errata page as errata.html links it,
	// capturing the two parts of the release the name runs together:
	// "errata80.html" is 8.0's.
	pagePattern = regexp.MustCompile(`^errata([0-9]+)([0-9])\.html$`)

	// pageEndPattern is how an errata page ends: its list of errata closed,
	// and a rule under it. Every page has it once, the page of a release that
	// has just shipped included, whose list holds "None yet.".
	pageEndPattern = regexp.MustCompile(`(?i)</ul>\s*<hr>`)

	// indexEndPattern is how the patch tree's index ends its listing, which it
	// holds in a table.
	indexEndPattern = regexp.MustCompile(`(?i)</table>`)

	// navEndPattern is how errata.html ends its links to the errata pages,
	// which it holds in a nav.
	navEndPattern = regexp.MustCompile(`(?i)</nav>`)

	// releasesWithBinaries are the releases whose archives hold binaries
	// beside their patches, which are left out. No release since 2.9 has had
	// one and these are long out of support, so the list is whole: a binary
	// in any other release is not expected, and fails the fetch rather than
	// going missing from it.
	releasesWithBinaries = []string{"2.2", "2.3", "2.4", "2.8", "2.9"}
)

// binarySniffLen is how much of a file isBinary looks at, as much as git does.
const binarySniffLen = 8000

// blockSize is the size of a tar block. An entry's header and its data each
// take whole blocks, and two blocks of zeros end an archive.
const blockSize = 512

type options struct {
	dir   string
	retry int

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

func Fetch(opts ...Option) error {
	options := &options{
		dir:   filepath.Join(util.CacheDir(), "fetch", "openbsd", "errata"),
		retry: 3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	// Every body here is a page or a release's archive, 2.3's the largest at
	// about 11 MB, small enough to be read whole first, which has one cut off
	// partway asked for again like a request that got no response.
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(utilhttp.BufferBody(options.httpClient)))

	if err := options.fetchPatches(client); err != nil {
		return errors.Wrap(err, "fetch patches")
	}

	if err := options.fetchErrata(client); err != nil {
		return errors.Wrap(err, "fetch errata")
	}

	// Each section is required, and not each release: a release is in the
	// tree from the day it ships, before it has an erratum to put in it.
	if err := util.EnsureWritten(options.dir, util.WithRequire(filepath.Join("origin", "patches"), filepath.Join("origin", "errata"))); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

// fetchPatches stores the files of every release archive the patch tree's
// index links.
func (opts options) fetchPatches(client *utilhttp.Client) error {
	releases, err := listReleases(client)
	if err != nil {
		return errors.Wrap(err, "list releases")
	}

	for _, r := range releases {
		slog.Info("Fetch OpenBSD Patches", slog.String("release", r))
		if err := opts.fetchArchive(client, r); err != nil {
			return errors.Wrapf(err, "fetch %s.tar.gz", r)
		}
	}

	return nil
}

// listReleases reads the releases off the patch tree's index, by the archive
// each has. A release directory without one is skipped with a warning: the
// archives are built together, every one of them in the same minute, so a
// release added since they were last built has its directory and not yet its
// archive.
func listReleases(client *utilhttp.Client) ([]string, error) {
	bs, err := get(client, patchesURL)
	if err != nil {
		return nil, errors.Wrap(err, "get index")
	}

	// An index cut off partway lists only the releases before the cut, and
	// the rest would be recorded as deleted. Parsing would close the table, so
	// its end is looked for in the bytes as served.
	if !indexEndPattern.Match(bs) {
		return nil, errors.Errorf("unexpected end of index. expected: %q, actual: %q", "the listing closed by </table>", "none")
	}

	d, err := goquery.NewDocumentFromReader(bytes.NewReader(bs))
	if err != nil {
		return nil, errors.Wrap(err, "parse as html")
	}

	var releases, dirs []string
	d.Find("a[href]").Each(func(_ int, s *goquery.Selection) {
		href, _ := s.Attr("href")
		if m := archivePattern.FindStringSubmatch(href); m != nil {
			if !slices.Contains(releases, m[1]) {
				releases = append(releases, m[1])
			}
			return
		}
		if m := releaseDirPattern.FindStringSubmatch(href); m != nil {
			dirs = append(dirs, m[1])
		}
	})
	if len(releases) == 0 {
		return nil, errors.Errorf("unexpected index. expected: %q, actual: %q", "links to <release>.tar.gz", "none")
	}

	for _, dir := range dirs {
		if !slices.Contains(releases, dir) {
			slog.Warn("Skip a release without its archive", slog.String("release", dir))
		}
	}

	return releases, nil
}

// fetchArchive stores the files of release's archive under
// origin/patches/<release>, leaving out the binaries of releasesWithBinaries.
func (opts options) fetchArchive(client *utilhttp.Client, release string) error {
	u, err := url.JoinPath(patchesURL, fmt.Sprintf("%s.tar.gz", release))
	if err != nil {
		return errors.Wrap(err, "join url path")
	}

	bs, err := get(client, u)
	if err != nil {
		return errors.Wrapf(err, "get %s", u)
	}

	gr, err := gzip.NewReader(bytes.NewReader(bs))
	if err != nil {
		return errors.Wrap(err, "create gzip reader")
	}
	defer gr.Close()

	root := filepath.Join(opts.dir, "origin", "patches", release)

	// cr counts what the tar reader takes of the stream and keeps the last two
	// blocks of it, and end is where the last entry it returned ends, padding
	// included, for the check of the end of the archive.
	cr := &countingReader{r: gr}
	var end int64

	written := 0
	tr := tar.NewReader(cr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.Wrap(err, "next tar reader")
		}

		// The type is read off the flag and not off FileInfo, which takes a
		// hard link for a regular file, one that holds nothing.
		switch hdr.Typeflag {
		case tar.TypeDir:
			end = cr.n
			continue
		case tar.TypeReg:
		default:
			return errors.Errorf("unexpected type flag of %s. expected: %q, actual: %q", hdr.Name, []string{"0 (regular file)", "5 (directory)"}, string(hdr.Typeflag))
		}

		// Every path in an archive starts with its release, as in
		// "8.0/common/001_ppp.patch.sig". The rest of it is joined under the
		// release's root, and has to stay there.
		name, ok := strings.CutPrefix(hdr.Name, fmt.Sprintf("%s/", release))
		if !ok {
			return errors.Errorf("unexpected path. expected: %q, actual: %q", fmt.Sprintf("%s/...", release), hdr.Name)
		}

		content, err := io.ReadAll(tr)
		if err != nil {
			return errors.Wrapf(err, "read %s", hdr.Name)
		}
		// The tar reader has taken the data whole, and none of the padding
		// that fills out its last block.
		end = (cr.n + blockSize - 1) / blockSize * blockSize

		if isBinary(content) {
			if !slices.Contains(releasesWithBinaries, release) {
				return errors.Errorf("unexpected content of %s. expected: %q, actual: %q", hdr.Name, "text", "binary")
			}
			slog.Info("Skip a binary file", slog.String("release", release), slog.String("path", hdr.Name), slog.Int("size", len(content)))
			continue
		}

		p, err := utilfilepath.Join(root, name)
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := write(p, content); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
		written++
	}

	// An archive ends with two blocks of zeros, and the tar reader reads them
	// as its end, stopping right after them. It reads a stream that stops
	// short of them at a block boundary as an end just the same: one that
	// holds nothing at all, one cut off after an entry, and one cut off after
	// the pax header of an entry still to come, whose blocks the reader takes
	// in looking for the entry. A pax header followed by the end itself is
	// read as the end too, and the entry it was for is missing. The commit
	// would then record the files the archive no longer holds as deleted. So
	// the reader has to have taken exactly two blocks after the last entry,
	// and both have to be zeros.
	switch {
	case cr.n-end != 2*blockSize:
		return errors.Errorf("unexpected end of archive. expected: %q, actual: %q", "two zero blocks after the last entry", fmt.Sprintf("%d bytes after it", cr.n-end))
	case cr.tail != [2 * blockSize]byte{}:
		return errors.Errorf("unexpected end of archive. expected: %q, actual: %q", "two zero blocks after the last entry", "blocks that are not zeros")
	}

	// The tar reader stops at the end of the archive. What follows it in the
	// stream fills out the archive's last record with zeros; anything else is
	// an archive of its own, or part of one, that the tar reader never reads.
	// Reading the stream to its end is also what checks it against the
	// checksum it ends with, which makes data damaged anywhere in it, or a
	// stream cut off after the archive, an error.
	if _, err := io.Copy(zerosOnly{}, gr); err != nil {
		return errors.Wrap(err, "read the rest of the gzip stream")
	}

	// A release that has just shipped has no erratum yet, so this is no error,
	// but it looks the same as an archive that came back without the files it
	// had, which the commit then records as deleted.
	if written == 0 {
		slog.Warn("No file in the archive of a release", slog.String("release", release))
	}

	return nil
}

// fetchErrata stores each errata page errata.html links under origin/errata.
func (opts options) fetchErrata(client *utilhttp.Client) error {
	pages, err := listPages(client)
	if err != nil {
		return errors.Wrap(err, "list pages")
	}

	for _, page := range pages {
		slog.Info("Fetch OpenBSD Errata", slog.String("page", page))

		u, err := url.JoinPath(siteURL, page)
		if err != nil {
			return errors.Wrap(err, "join url path")
		}

		bs, err := get(client, u)
		if err != nil {
			return errors.Wrapf(err, "get %s", u)
		}

		m := pagePattern.FindStringSubmatch(page)
		if m == nil {
			return errors.Errorf("unexpected page. expected: %q, actual: %q", "errata<release>.html", page)
		}
		if err := validatePage(bs, fmt.Sprintf("%s.%s", m[1], m[2])); err != nil {
			return errors.Wrapf(err, "validate %s", u)
		}

		p, err := utilfilepath.Join(opts.dir, "origin", "errata", page)
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := write(p, bs); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
	}

	return nil
}

// validatePage rejects a body that is not the whole errata page of release.
//
// The title is checked for which page it is: every page names its release in
// it, from errata20.html to the newest -- "OpenBSD 8.0 Errata" -- and the page
// of another release, or a page that is no errata page at all, does not. It is
// matched loosely, as openssh-security matches its own: the name and the
// release are the part that identifies the page.
//
// The end is checked for whether all of it came, which the title at the top
// says nothing about. openssh-security counts its entries for that, but a
// release that has just shipped has none; what every page has is the end of
// its list of errata. It is looked for in the bytes as served, since parsing
// would close the list of a page cut off inside it.
func validatePage(bs []byte, release string) error {
	d, err := goquery.NewDocumentFromReader(bytes.NewReader(bs))
	if err != nil {
		return errors.Wrap(err, "parse as html")
	}

	if title := strings.TrimSpace(d.Find("title").First().Text()); !strings.Contains(title, fmt.Sprintf("OpenBSD %s", release)) {
		return errors.Errorf("unexpected title. expected: %q, actual: %q", fmt.Sprintf("a title naming OpenBSD %s", release), title)
	}

	if !pageEndPattern.Match(bs) {
		return errors.Errorf("unexpected end of page. expected: %q, actual: %q", "the list of errata closed by </ul> and <hr>", "none")
	}

	return nil
}

// listPages reads the errata pages off errata.html, which links one per
// release, errata20.html to the newest.
func listPages(client *utilhttp.Client) ([]string, error) {
	u, err := url.JoinPath(siteURL, "errata.html")
	if err != nil {
		return nil, errors.Wrap(err, "join url path")
	}

	bs, err := get(client, u)
	if err != nil {
		return nil, errors.Wrapf(err, "get %s", u)
	}

	// As with the patch tree's index, a page cut off partway lists only the
	// pages before the cut. The links end with the nav that holds them.
	if !navEndPattern.Match(bs) {
		return nil, errors.Errorf("unexpected end of errata.html. expected: %q, actual: %q", "the links closed by </nav>", "none")
	}

	d, err := goquery.NewDocumentFromReader(bytes.NewReader(bs))
	if err != nil {
		return nil, errors.Wrap(err, "parse as html")
	}

	var pages []string
	d.Find("a[href]").Each(func(_ int, s *goquery.Selection) {
		href, _ := s.Attr("href")
		if pagePattern.MatchString(href) && !slices.Contains(pages, href) {
			pages = append(pages, href)
		}
	})
	if len(pages) == 0 {
		return nil, errors.Errorf("unexpected errata.html. expected: %q, actual: %q", "links to errata<release>.html", "none")
	}

	return pages, nil
}

// get returns the body of the 200 response to a GET of u, which is not empty.
func get(client *utilhttp.Client, u string) ([]byte, error) {
	resp, err := client.Get(u)
	if err != nil {
		return nil, errors.Wrap(err, "fetch")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	bs, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, errors.Wrap(err, "read response body")
	}

	// Nothing fetched here is ever empty: an archive with no file in it is
	// still a gzip stream, and a release without an erratum still has a page
	// saying so. An empty body stored as an errata page would leave the page
	// with nothing in it.
	if len(bs) == 0 {
		return nil, errors.Errorf("unexpected response body. expected: %q, actual: %q", "content", "empty")
	}

	return bs, nil
}

// zerosOnly is a writer that takes zeros, and fails on any other byte.
type zerosOnly struct{}

func (zerosOnly) Write(p []byte) (int, error) {
	if i := slices.IndexFunc(p, func(b byte) bool { return b != 0 }); i >= 0 {
		return i, errors.Errorf("unexpected data after the end of archive. expected: %q, actual: %q", "zeros", fmt.Sprintf("byte %#02x", p[i]))
	}
	return len(p), nil
}

// countingReader counts the bytes read through it, and keeps the last two
// blocks of them in tail. Until two blocks have been read, tail starts with the
// zeros it was made with.
type countingReader struct {
	r    io.Reader
	n    int64
	tail [2 * blockSize]byte
}

// Read passes on what the underlying reader returns, its error included as it
// is: the tar reader tells the end of the stream by io.EOF.
func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if n >= len(c.tail) {
		copy(c.tail[:], p[n-len(c.tail):n])
	} else {
		copy(c.tail[:], c.tail[n:])
		copy(c.tail[len(c.tail)-n:], p[:n])
	}
	return n, err
}

// isBinary reports whether content is a binary rather than text, by the test
// git applies: a NUL byte among the first 8000 bytes. A patch, a README and a
// source file have none; the kernels and the compressed archives of the early
// releases have one within their first few bytes.
func isBinary(content []byte) bool {
	return bytes.IndexByte(content[:min(len(content), binarySniffLen)], 0) >= 0
}

// write stores content at path as it is.
func write(path string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), os.ModePerm); err != nil {
		return errors.Wrapf(err, "mkdir %s", filepath.Dir(path))
	}

	if err := os.WriteFile(path, content, 0666); err != nil {
		return errors.Wrapf(err, "write %s", path)
	}

	return nil
}
