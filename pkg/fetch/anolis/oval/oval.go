package oval

import (
	"bufio"
	"encoding/json/v2"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://anas.openanolis.cn/api/data/OVAL/"

// emptyFiles lists the OVAL files that upstream lists but serves empty. Each is
// skipped, and the tree of its version is kept from the last fetch, since an
// empty file says nothing about the version, and writing nothing for it would
// read as the version's withdrawal. It is a stopgap until upstream serves the
// file again: a listed file served with content fails the fetch, as does one
// no longer listed, so the entry is removed rather than left behind, with the
// tree it keeps.
//
// anolis-8.oval.xml has been served empty since at least 2026-11-29: the list
// gives it a size of 0.0, and it answers 200 with no body, though it is
// regenerated every day. Reported to ansa-announce@lists.openanolis.cn on
// 2026-12-02.
//
// The tree is kept only if it is on disk. vuls-data-db's dotgit pull leaves the
// worktree empty, so its fetch-anolis-oval workflow restores 8/ from a pinned
// commit after the fetch (vulsio/vuls-data-db#287), as fetch-amazon does for
// the tree fetch amazon keeps. Each puts the tree where the fetch wrote, under
// raw/ once there is one (vulsio/vuls-data-db#311): beside a raw/, a tree at
// the top is not read, as the extractor reads raw/ alone once there is one.
var emptyFiles = map[string]struct{}{
	"anolis-8.oval.xml": {},
}

// errEmptyFile is what fetch returns for a file served with no body.
var errEmptyFile = errors.New("empty file")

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
		baseURL: baseURL,
		dir:     filepath.Join(util.CacheDir(), "fetch", "anolis", "oval"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	// The trees of the versions emptyFiles names are kept, as no fetch can
	// rebuild them while upstream serves their files empty. WithKeep names
	// entries directly under the tree it sweeps, so the root is swept of all
	// but .git and raw/, and raw/ of all but those trees. A repository fetched
	// before this fetcher wrote under raw/ holds them at its top, so they are
	// moved under raw/ first.
	keeps := make([]string, 0, len(emptyFiles))
	for name := range emptyFiles {
		keeps = append(keeps, version(name))
	}
	if err := util.MoveUnderRaw(options.dir, keeps...); err != nil {
		return errors.Wrapf(err, "move %s under %s", strings.Join(keeps, ", "), filepath.Join(options.dir, "raw"))
	}
	if err := util.RemoveAll(options.dir, util.WithKeep(".git", "raw")); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}
	if err := util.RemoveAll(filepath.Join(options.dir, "raw"), util.WithKeep(keeps...)); err != nil {
		return errors.Wrapf(err, "remove %s", filepath.Join(options.dir, "raw"))
	}

	slog.Info("Fetch Anolis OS OVAL")
	ovals, err := options.fetchList()
	if err != nil {
		return errors.Wrap(err, "fetch list")
	}
	for name := range emptyFiles {
		if !slices.Contains(ovals, name) {
			return errors.Errorf("%s is no longer listed; remove it from emptyFiles", name)
		}
	}

	for _, ovalname := range ovals {
		ver := version(ovalname)

		slog.Info("Fetch Anolis OS OVAL", slog.String("version", ver))
		root, err := options.fetch(ovalname)
		if _, ok := emptyFiles[ovalname]; ok {
			switch {
			case errors.Is(err, errEmptyFile):
				// Its tree from the last fetch stays as it is.
				continue
			case err == nil:
				return errors.Errorf("%s is served with content now; remove it from emptyFiles", ovalname)
			}
		}
		if err != nil {
			return errors.Wrapf(err, "fetch anolis %s oval", ver)
		}

		slog.Info("Fetch Anolis OS Definitions", slog.String("version", ver))
		bar := progressbar.Default(int64(len(root.Definitions.Definition)))
		for _, def := range root.Definitions.Definition {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), ver, "definitions", fmt.Sprintf("%s.json", def.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, def); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch Anolis OS Tests", slog.String("version", ver))
		bar = progressbar.Default(int64(len(root.Tests.RpminfoTest) + len(root.Tests.Textfilecontent54Test)))
		for _, test := range root.Tests.RpminfoTest {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), ver, "tests", "rpminfo_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, test := range root.Tests.Textfilecontent54Test {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), ver, "tests", "textfilecontent54_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch Anolis OS Objects", slog.String("version", ver))
		bar = progressbar.Default(int64(len(root.Objects.RpminfoObject) + len(root.Objects.Textfilecontent54Object)))
		for _, object := range root.Objects.RpminfoObject {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), ver, "objects", "rpminfo_object", fmt.Sprintf("%s.json", object.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, object); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, object := range root.Objects.Textfilecontent54Object {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), ver, "objects", "textfilecontent54_object", fmt.Sprintf("%s.json", object.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, object); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch Anolis OS States", slog.String("version", ver))
		bar = progressbar.Default(int64(len(root.States.RpminfoState) + len(root.States.Textfilecontent54State)))
		for _, state := range root.States.RpminfoState {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), ver, "states", "rpminfo_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, state); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, state := range root.States.Textfilecontent54State {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), ver, "states", "textfilecontent54_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, state); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()
	}

	// A kept tree is there whatever the fetch got, so it does not count as
	// written. WithIgnore names entries directly under the tree it checks, so
	// the check is of raw/, the only tree the fetch writes.
	if err := util.EnsureWritten(filepath.Join(options.dir, "raw"), util.WithIgnore(keeps...)); err != nil {
		return errors.Wrapf(err, "ensure written %s", filepath.Join(options.dir, "raw"))
	}

	return nil
}

func (opts options) fetchList() ([]string, error) {
	u, err := url.Parse(opts.baseURL)
	if err != nil {
		return nil, errors.Wrap(err, "parse url")
	}
	q := u.Query()
	q.Set("format", "json")
	u.RawQuery = q.Encode()

	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(opts.retry), utilhttp.WithClientHTTPClient(opts.httpClient)).Get(u.String())
	if err != nil {
		return nil, errors.Wrap(err, "fetch list")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var l list
	if err := json.UnmarshalRead(resp.Body, &l); err != nil {
		return nil, errors.Wrap(err, "decode json")
	}

	fs := make([]string, 0, len(l.Data.Data))
	for _, d := range l.Data.Data {
		fs = append(fs, d.Name)
	}

	return fs, nil
}

func (opts options) fetch(ovalname string) (*root, error) {
	u, err := url.JoinPath(opts.baseURL, ovalname)
	if err != nil {
		return nil, errors.Wrap(err, "join url path")
	}

	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(opts.retry), utilhttp.WithClientHTTPClient(opts.httpClient)).Get(u)
	if err != nil {
		return nil, errors.Wrapf(err, "fetch %s", u)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	br := bufio.NewReader(resp.Body)
	if _, err := br.Peek(1); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.Wrapf(errEmptyFile, "fetch %s", u)
		}
		return nil, errors.Wrapf(err, "read %s", u)
	}

	var r root
	if err := xml.NewDecoder(br).Decode(&r); err != nil {
		return nil, errors.Wrap(err, "decode xml")
	}

	return &r, nil
}

// version is the version an OVAL file is for: "8" for anolis-8.oval.xml.
func version(ovalname string) string {
	return strings.TrimPrefix(strings.TrimSuffix(ovalname, ".oval.xml"), "anolis-")
}
