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

// Fetch writes, for each kernel branch, what the source tarball of its latest
// release holds about how the kernel is built:
//
//	<dir>/<branch>/release.json  the release: its entry of releases.json, or its version and source
//	<dir>/<branch>/files.json    every file and symbolic link in the tree
//	<dir>/<branch>/origin/<path> each Makefile*, Kbuild* and Kconfig* as served
//
// A branch is <major>.<minor>, and <major>.<minor>.<patch> for 2.6. A
// directory is named by its branch rather than by the release, so that a new
// stable release changes the files that changed instead of renaming the tree.
//
// The branches are every one cdn.kernel.org has a tarball of, from 2.6.0 on,
// found in its directory listings, and the stable and longterm ones
// releases.json lists; a branch that has reached its end of life keeps its
// last release. A branch already in dir at its latest release is left as it
// is but for its release.json, so that only the branches with a new release
// have their tarball fetched; a branch in dir that is no longer found is left
// as it is too. dir is to hold what an earlier fetch wrote, as a checkout of
// the repository the tree is distributed as does.
func Fetch(opts ...Option) error {
	options := &options{
		dir:   filepath.Join(util.CacheDir(), "fetch", "linux", "kbuild"),
		retry: 3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	slog.Info("Fetch Linux Kernel Kbuild")
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))

	rs, err := fetchReleases(client)
	if err != nil {
		return errors.Wrap(err, "fetch releases")
	}
	listed, err := selectReleases(rs)
	if err != nil {
		return errors.Wrap(err, "select releases")
	}
	found, err := findReleases(client)
	if err != nil {
		return errors.Wrap(err, "find releases")
	}
	targets, err := mergeReleases(listed, found)
	if err != nil {
		return errors.Wrap(err, "merge releases")
	}
	if len(targets) == 0 {
		return errors.Errorf("unexpected releases. expected: a release with a tarball, actual: none in releases.json and the listings of %s", cdnURL)
	}

	existing, err := readBranches(options.dir)
	if err != nil {
		return errors.Wrapf(err, "read branches in %s", options.dir)
	}
	keep := []string{".git"}
	reuse := make(map[string]bool)
	for branch, version := range existing {
		t, ok := targets[branch]
		switch {
		case !ok:
			slog.Warn("Keep a branch no longer found", slog.String("branch", branch), slog.String("version", version))
		case version == t.Version:
			reuse[branch] = true
		default:
			continue
		}
		keep = append(keep, branch)
	}
	if err := util.RemoveAll(options.dir, util.WithKeep(keep...)); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	branches := slices.Sorted(maps.Keys(targets))
	origins := make([]string, 0, len(keep)-1+len(branches))
	for _, branch := range keep[1:] {
		if !reuse[branch] {
			origins = append(origins, filepath.Join(branch, "origin"))
		}
	}
	for _, branch := range branches {
		r := targets[branch]
		origins = append(origins, filepath.Join(branch, "origin"))
		if reuse[branch] {
			if err := util.Write(filepath.Join(options.dir, branch, "release.json"), r); err != nil {
				return errors.Wrapf(err, "write %s", filepath.Join(options.dir, branch, "release.json"))
			}
			continue
		}
		slog.Info("Fetch Linux Kernel source", slog.String("version", r.Version))
		if err := fetchSource(client, r, filepath.Join(options.dir, branch)); err != nil {
			return errors.Wrapf(err, "fetch linux %s source", r.Version)
		}
	}

	// release.json and files.json are written whatever the tarball held, so
	// what each branch is required to hold is the Kbuild files of its own.
	if err := util.EnsureWritten(options.dir, util.WithRequire(origins...)); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

// readBranches returns the release version of each branch directory under dir
// that holds the files a fetch writes for it.
func readBranches(dir string) (map[string]string, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, errors.Wrapf(err, "read dir %s", dir)
	}
	m := make(map[string]string)
	for _, e := range es {
		if !e.IsDir() || !reBranch.MatchString(e.Name()) {
			continue
		}
		complete := true
		for _, name := range []string{"files.json", "origin"} {
			if _, err := os.Stat(filepath.Join(dir, e.Name(), name)); err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					return nil, errors.Wrapf(err, "stat %s", filepath.Join(dir, e.Name(), name))
				}
				complete = false
			}
		}
		if !complete {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name(), "release.json"))
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return nil, errors.Wrapf(err, "open %s", filepath.Join(dir, e.Name(), "release.json"))
		}
		var r Release
		err = json.UnmarshalRead(f, &r)
		f.Close()
		if err != nil {
			return nil, errors.Wrapf(err, "decode %s", filepath.Join(dir, e.Name(), "release.json"))
		}
		if branchOf(r.Version) != e.Name() {
			return nil, errors.Errorf("unexpected release. expected: a release of %s, actual: %s", e.Name(), r.Version)
		}
		m[e.Name()] = r.Version
	}
	return m, nil
}

var (
	reBranch  = regexp.MustCompile(`^(2\.6\.\d+|[3-9]\d*\.\d+)$`)
	reVersion = regexp.MustCompile(`^(?:2\.6\.\d+(?:\.\d+)?|[3-9]\d*\.\d+(?:\.\d+)?)$`)

	reHref = regexp.MustCompile(`href="([^"]+)"`)
	// reListingDir is a directory of the listings that holds releases, or
	// directories that do: v<major>.x for 3 and later, v2.6, its longterm and
	// a branch of that.
	reListingDir = regexp.MustCompile(`^(?:v[3-9]\d*\.x|v2\.6|longterm|v2\.6\.\d+)/$`)
	reTarball    = regexp.MustCompile(`^linux-(\d+\.\d+(?:\.\d+){0,2})\.tar\.xz$`)
)

// branchOf returns the branch of a release version: 2.6.<patch> for 2.6, and
// <major>.<minor> after it.
func branchOf(v string) string {
	ss := strings.Split(v, ".")
	if ss[0] == "2" && len(ss) >= 3 {
		return strings.Join(ss[:3], ".")
	}
	return strings.Join(ss[:min(2, len(ss))], ".")
}

// findReleases keys the releases cdn.kernel.org has a tarball of by their
// branch, the latest of a branch winning, from the directory listings under
// pub/linux/kernel: v<major>.x/ for 3 and later, and for 2.6 v2.6/,
// v2.6/longterm/ and v2.6/longterm/v2.6.<patch>/.
func findReleases(client *utilhttp.Client) (map[string]Release, error) {
	m := make(map[string]Release)
	queue := []string{fmt.Sprintf("%s/", cdnURL)}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]

		hrefs, err := listDir(client, u)
		if err != nil {
			return nil, errors.Wrapf(err, "list %s", u)
		}
		for _, h := range hrefs {
			if reListingDir.MatchString(h) {
				queue = append(queue, fmt.Sprintf("%s%s", u, h))
				continue
			}
			sm := reTarball.FindStringSubmatch(h)
			if sm == nil || !reVersion.MatchString(sm[1]) {
				continue
			}
			source := fmt.Sprintf("%s%s", u, h)
			if err := putLatest(m, Release{Version: sm[1], Source: &source}); err != nil {
				return nil, errors.Wrap(err, "put a release")
			}
		}
	}
	return m, nil
}

// listDir returns the links of a directory listing.
func listDir(client *utilhttp.Client, u string) ([]string, error) {
	resp, err := client.Get(u)
	if err != nil {
		return nil, errors.Wrapf(err, "fetch %s", u)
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
	ms := reHref.FindAllSubmatch(bs, -1)
	hrefs := make([]string, 0, len(ms))
	for _, m := range ms {
		hrefs = append(hrefs, string(m[1]))
	}
	return hrefs, nil
}

// putLatest puts r into m under its branch unless m holds a later release of
// it.
func putLatest(m map[string]Release, r Release) error {
	v, err := version.NewVersion(r.Version)
	if err != nil {
		return errors.Wrapf(err, "parse version %s", r.Version)
	}
	branch := branchOf(r.Version)
	if cur, ok := m[branch]; ok {
		cv, err := version.NewVersion(cur.Version)
		if err != nil {
			return errors.Wrapf(err, "parse version %s", cur.Version)
		}
		if v.LessThanOrEqual(cv) {
			return nil
		}
	}
	m[branch] = r
	return nil
}

// mergeReleases keys the latest release of each branch: of those listed in
// releases.json and those found in the listings, the latest, and the entry of
// releases.json for a release in both.
func mergeReleases(listed, found map[string]Release) (map[string]Release, error) {
	m := make(map[string]Release, len(found))
	for _, r := range found {
		if err := putLatest(m, r); err != nil {
			return nil, errors.Wrap(err, "put a found release")
		}
	}
	for branch, r := range listed {
		if cur, ok := m[branch]; ok && cur.Version == r.Version {
			m[branch] = r
			continue
		}
		if err := putLatest(m, r); err != nil {
			return nil, errors.Wrap(err, "put a listed release")
		}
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
func selectReleases(rs []Release) (map[string]Release, error) {
	m := make(map[string]Release)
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
		if !reVersion.MatchString(r.Version) {
			return nil, errors.Errorf("unexpected version format. expected: %q, actual: %q", "<major>.<minor>[.<patch>]", r.Version)
		}

		if err := putLatest(m, r); err != nil {
			return nil, errors.Wrap(err, "put a release")
		}
	}
	return m, nil
}

// fetchSource writes what the tarball of r holds into dir.
func fetchSource(client *utilhttp.Client, r Release, dir string) error {
	resp, err := client.Get(*r.Source)
	if err != nil {
		return errors.Wrapf(err, "fetch %s", *r.Source)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d from %s", resp.StatusCode, *r.Source)
	}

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
