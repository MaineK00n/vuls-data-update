package kbuild

import (
	"archive/tar"
	"encoding/json/v2"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/hashicorp/go-version"
	"github.com/pkg/errors"
	"github.com/ulikunitz/xz"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const (
	releasesURL = "https://www.kernel.org/releases.json"
	cdnURL      = "https://cdn.kernel.org/pub/linux/kernel"
)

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

// Fetch writes, for each kernel branch, what the source tarball of a release
// of it holds about how the kernel is built:
//
//	<dir>/<branch>/release.json  the release: its entry of releases.json, or its version and source
//	<dir>/<branch>/files.json    every file and symbolic link in the tree
//	<dir>/<branch>/origin/<path> each Makefile*, Kbuild* and Kconfig* as served
//
// A branch is <major>.<minor>, and <major>.<minor>.<patch> for 2.6. A
// directory is named by its branch rather than by the release, so that a new
// stable release changes the files that changed instead of renaming the tree.
//
// Without versions, Fetch writes the latest release of each branch kernel.org
// lists in releases.json. With versions, it writes those releases, such as the
// last of a branch that has reached its end of life. Either way, the branches
// it does not write are left as they are: a branch kernel.org no longer lists
// keeps its last release, so its tarball is fetched once, by version.
func Fetch(versions []string, opts ...Option) error {
	options := &options{
		dir:   filepath.Join(util.CacheDir(), "fetch", "linux", "kbuild"),
		retry: 3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	slog.Info("Fetch Linux Kernel Kbuild")
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))

	targets, err := func() (map[string]target, error) {
		if len(versions) > 0 {
			return selectVersions(versions)
		}
		rs, err := fetchReleases(client)
		if err != nil {
			return nil, errors.Wrap(err, "fetch releases")
		}
		return selectReleases(rs)
	}()
	if err != nil {
		return errors.Wrap(err, "select releases")
	}

	kept, err := keptBranches(options.dir, targets)
	if err != nil {
		return errors.Wrapf(err, "list branches in %s", options.dir)
	}
	if err := util.RemoveAll(options.dir, util.WithKeep(append([]string{".git"}, kept...)...)); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	branches := slices.Sorted(maps.Keys(targets))
	origins := make([]string, 0, len(branches))
	for _, branch := range branches {
		t := targets[branch]
		slog.Info("Fetch Linux Kernel source", slog.String("version", t.release.Version))
		if err := fetchSource(client, t, filepath.Join(options.dir, branch)); err != nil {
			return errors.Wrapf(err, "fetch linux %s source", t.release.Version)
		}
		origins = append(origins, filepath.Join(branch, "origin"))
	}

	// release.json and files.json are written whatever the tarball held, so
	// what each branch is required to hold is the Kbuild files of its own;
	// the branches left as they were are not what this run wrote.
	if err := util.EnsureWritten(options.dir, util.WithIgnore(append([]string{".git"}, kept...)...), util.WithRequire(origins...)); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

// target is a release to fetch, with the URLs its tarball may be at, tried in
// order.
type target struct {
	release Release
	sources []string
}

// keptBranches returns the branch directories under dir that targets does not
// write.
func keptBranches(dir string, targets map[string]target) ([]string, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, errors.Wrapf(err, "read dir %s", dir)
	}
	var kept []string
	for _, e := range es {
		if _, ok := targets[e.Name()]; ok || !e.IsDir() || !reBranch.MatchString(e.Name()) {
			continue
		}
		kept = append(kept, e.Name())
	}
	return kept, nil
}

var (
	reBranch  = regexp.MustCompile(`^(2\.6\.\d+|[3-9]\d*\.\d+)$`)
	reVersion = regexp.MustCompile(`^(?:2\.6\.\d+(?:\.\d+)?|[3-9]\d*\.\d+(?:\.\d+)?)$`)
)

// branchOf returns the branch of a release version: 2.6.<patch> for 2.6, and
// <major>.<minor> after it.
func branchOf(v string) string {
	ss := strings.Split(v, ".")
	if ss[0] == "2" {
		return strings.Join(ss[:3], ".")
	}
	return strings.Join(ss[:2], ".")
}

// selectVersions keys the releases of versions by their branch. A tarball of
// 2.6 is in v2.6/, or, for the later releases of its longterm branches, in
// v2.6/longterm/v2.6.<patch>/; one of a later major is in v<major>.x/.
func selectVersions(versions []string) (map[string]target, error) {
	m := make(map[string]target, len(versions))
	for _, v := range versions {
		if !reVersion.MatchString(v) {
			return nil, errors.Errorf("unexpected version format. expected: %q, actual: %q", "2.6.<patch>[.<sub>] or <major>.<minor>[.<patch>] (3 and later)", v)
		}
		branch := branchOf(v)
		if cur, ok := m[branch]; ok {
			return nil, errors.Errorf("unexpected versions. expected: one version of a branch, actual: %s and %s of %s", cur.release.Version, v, branch)
		}
		major := strings.SplitN(v, ".", 2)[0]
		var sources []string
		if major == "2" {
			sources = []string{
				fmt.Sprintf("%s/v2.6/linux-%s.tar.xz", cdnURL, v),
				fmt.Sprintf("%s/v2.6/longterm/v%s/linux-%s.tar.xz", cdnURL, branch, v),
			}
		} else {
			sources = []string{fmt.Sprintf("%s/v%s.x/linux-%s.tar.xz", cdnURL, major, v)}
		}
		m[branch] = target{release: Release{Version: v}, sources: sources}
	}
	return m, nil
}

func fetchReleases(client *utilhttp.Client) ([]Release, error) {
	resp, err := client.Get(releasesURL)
	if err != nil {
		return nil, errors.Wrap(err, "fetch releases.json")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var rs releases
	if err := json.UnmarshalRead(resp.Body, &rs); err != nil {
		return nil, errors.Wrap(err, "decode json")
	}

	return rs.Releases, nil
}

// selectReleases keys the releases that have been released by their branch,
// the latest of a branch winning. Those are the stable and longterm releases
// and a mainline that is not a release candidate; a release candidate's
// tarball is a snapshot from the web interface of git.kernel.org, which turns
// away clients that are not browsers, and linux-next has no tarball.
func selectReleases(rs []Release) (map[string]target, error) {
	m := make(map[string]target)
	for _, r := range rs {
		switch r.Moniker {
		case "stable", "longterm":
		case "mainline":
			if strings.Contains(r.Version, "-rc") {
				continue
			}
		case "linux-next":
			continue
		default:
			slog.Warn("Skip a release of an unknown moniker", slog.String("moniker", r.Moniker), slog.String("version", r.Version))
			continue
		}

		if r.Source == nil {
			return nil, errors.Errorf("unexpected release. expected: a release with a source tarball, actual: %s %s without", r.Moniker, r.Version)
		}
		if !strings.HasSuffix(*r.Source, ".tar.xz") {
			return nil, errors.Errorf("unexpected source format. expected: %q, actual: %q", "*.tar.xz", *r.Source)
		}

		v, err := version.NewVersion(r.Version)
		if err != nil {
			return nil, errors.Wrapf(err, "parse version %s", r.Version)
		}

		// Segments pads a version to three, so a release of a new branch, such
		// as 7.4, has a minor as well.
		branch := fmt.Sprintf("%d.%d", v.Segments()[0], v.Segments()[1])
		if cur, ok := m[branch]; ok {
			cv, err := version.NewVersion(cur.release.Version)
			if err != nil {
				return nil, errors.Wrapf(err, "parse version %s", cur.release.Version)
			}
			if v.LessThanOrEqual(cv) {
				continue
			}
		}
		m[branch] = target{release: r, sources: []string{*r.Source}}
	}
	return m, nil
}

// getFirst gets the first of urls that is there.
func getFirst(client *utilhttp.Client, urls []string) (*http.Response, string, error) {
	for _, u := range urls {
		resp, err := client.Get(u)
		if err != nil {
			return nil, "", errors.Wrapf(err, "fetch %s", u)
		}
		switch resp.StatusCode {
		case http.StatusOK:
			return resp, u, nil
		case http.StatusNotFound:
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		default:
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			return nil, "", errors.Errorf("error response with status code %d from %s", resp.StatusCode, u)
		}
	}
	return nil, "", errors.Errorf("unexpected tarball location. expected: one of %q, actual: none found", urls)
}

func fetchSource(client *utilhttp.Client, t target, dir string) error {
	resp, source, err := getFirst(client, t.sources)
	if err != nil {
		return errors.Wrap(err, "fetch the tarball")
	}
	defer resp.Body.Close()

	r := t.release
	r.Source = &source

	xr, err := xz.NewReader(resp.Body)
	if err != nil {
		return errors.Wrap(err, "create xz reader")
	}

	tr := tar.NewReader(xr)
	prefix := fmt.Sprintf("linux-%s/", r.Version)
	var files []string
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.Wrap(err, "next tar reader")
		}

		// The directories are implied by the files, and the pax global header
		// carries the commit the tarball was made from, not a file.
		switch hdr.Typeflag {
		case tar.TypeReg, tar.TypeSymlink:
		default:
			continue
		}

		name, ok := strings.CutPrefix(hdr.Name, prefix)
		if !ok || name == "" {
			return errors.Errorf("unexpected tar header name. expected: %q, actual: %q", fmt.Sprintf("%s<path>", prefix), hdr.Name)
		}
		files = append(files, name)

		if hdr.Typeflag != tar.TypeReg || !isKbuild(name) {
			continue
		}

		p, err := utilfilepath.Join(dir, "origin", name)
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := write(p, tr); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
	}

	// The tar reader stops at the end of the archive, before the xz reader has
	// checked the rest of its stream: the check of the last block and the
	// index and footer that close it. Reading the stream to its end is what
	// makes a tarball cut off or damaged there an error.
	if _, err := io.Copy(io.Discard, xr); err != nil {
		return errors.Wrap(err, "read the rest of the xz stream")
	}

	slices.Sort(files)
	if err := util.Write(filepath.Join(dir, "files.json"), files); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(dir, "files.json"))
	}

	if err := util.Write(filepath.Join(dir, "release.json"), r); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(dir, "release.json"))
	}

	return nil
}

// isKbuild reports whether the file at name, a path in the tree, is one Kbuild
// or Kconfig reads: Makefile and Kbuild, Kconfig, and the files they include,
// which are named after them (Makefile.lib, Kbuild.include, Kconfig.debug and
// the like). The one exception is scripts/subarch.include, which the top
// Makefile includes to map `uname -m` to the directory under arch/.
func isKbuild(name string) bool {
	if name == "scripts/subarch.include" {
		return true
	}

	base := path.Base(name)
	for _, p := range []string{"Makefile", "Kbuild", "Kconfig"} {
		if strings.HasPrefix(base, p) {
			return true
		}
	}
	return false
}

// write stores what r holds at path as it is.
func write(path string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(path), os.ModePerm); err != nil {
		return errors.Wrapf(err, "mkdir %s", filepath.Dir(path))
	}

	f, err := os.Create(path)
	if err != nil {
		return errors.Wrapf(err, "create %s", path)
	}
	defer f.Close()

	if _, err := io.Copy(f, r); err != nil {
		return errors.Wrapf(err, "copy to %s", path)
	}

	return nil
}
