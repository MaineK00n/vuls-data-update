package kbuild

import (
	"archive/tar"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hashicorp/go-version"
	"github.com/pkg/errors"
	"github.com/ulikunitz/xz"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const releasesURL = "https://www.kernel.org/releases.json"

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

// Fetch writes, for each kernel branch kernel.org lists a release of, what
// the source tarball of that release holds about how the kernel is built:
//
//	<dir>/<major.minor>/release.json  the entry of releases.json
//	<dir>/<major.minor>/files.json    every file and symbolic link in the tree
//	<dir>/<major.minor>/origin/<path> each Makefile*, Kbuild* and Kconfig* as served
//
// A directory is named by its branch rather than by the release, so that a new
// stable release changes the files that changed instead of renaming the tree.
func Fetch(opts ...Option) error {
	options := &options{
		dir:   filepath.Join(util.CacheDir(), "fetch", "linux", "kbuild"),
		retry: 3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Linux Kernel Kbuild")
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))

	rs, err := fetchReleases(client)
	if err != nil {
		return errors.Wrap(err, "fetch releases")
	}

	targets, err := selectReleases(rs)
	if err != nil {
		return errors.Wrap(err, "select releases")
	}

	branches := slices.Sorted(maps.Keys(targets))
	origins := make([]string, 0, len(branches))
	for _, branch := range branches {
		r := targets[branch]
		slog.Info("Fetch Linux Kernel source", slog.String("version", r.Version))
		if err := fetchSource(client, r, filepath.Join(options.dir, branch)); err != nil {
			return errors.Wrapf(err, "fetch linux %s source", r.Version)
		}
		origins = append(origins, filepath.Join(branch, "origin"))
	}

	// release.json and files.json are written whatever the tarball held, so
	// what each branch is required to hold is the Kbuild files of its own.
	if err := util.EnsureWritten(options.dir, util.WithRequire(origins...)); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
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

		v, err := version.NewVersion(r.Version)
		if err != nil {
			return nil, errors.Wrapf(err, "parse version %s", r.Version)
		}

		// Segments pads a version to three, so a release of a new branch, such
		// as 7.4, has a minor as well.
		branch := fmt.Sprintf("%d.%d", v.Segments()[0], v.Segments()[1])
		if cur, ok := m[branch]; ok {
			cv, err := version.NewVersion(cur.Version)
			if err != nil {
				return nil, errors.Wrapf(err, "parse version %s", cur.Version)
			}
			if v.LessThanOrEqual(cv) {
				continue
			}
		}
		m[branch] = r
	}
	return m, nil
}

func fetchSource(client *utilhttp.Client, r Release, dir string) error {
	resp, err := client.Get(*r.Source)
	if err != nil {
		return errors.Wrapf(err, "fetch %s", *r.Source)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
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
