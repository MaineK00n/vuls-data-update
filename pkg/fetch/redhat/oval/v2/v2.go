package v2

import (
	"compress/bzip2"
	"encoding/json/v2"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const feedURL = "https://security.access.redhat.com/data/oval/v2/feed.json"

type options struct {
	feedURL string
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
		feedURL: feedURL,
		dir:     filepath.Join(util.CacheDir(), "fetch", "redhat", "oval", "v2"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch RedHat OVAL")
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(options.feedURL)
	if err != nil {
		return errors.Wrap(err, "fetch feed")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var f feed
	if err := json.UnmarshalRead(resp.Body, &f); err != nil {
		return errors.Wrap(err, "decode json")
	}

	var urls []string
	for _, e := range f.Feed.Entry {
		urls = append(urls, e.Content.Src)
	}

	for _, u := range urls {
		d, file := path.Split(u)
		name := strings.TrimSuffix(file, ".oval.xml.bz2")
		v := strings.TrimPrefix(path.Base(path.Clean(d)), "RHEL")

		slog.Info("Fetch RedHat OVAL", slog.String("version", v), slog.String("name", name))
		r, err := func() (*root, error) {
			resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(u)
			if err != nil {
				return nil, errors.Wrap(err, "fetch advisory")
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				_, _ = io.Copy(io.Discard, resp.Body)
				return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
			}

			var root root
			if err := xml.NewDecoder(bzip2.NewReader(resp.Body)).Decode(&root); err != nil {
				return nil, errors.Wrap(err, "decode xml")
			}

			return &root, nil
		}()
		if err != nil {
			return errors.Wrap(err, "fetch")
		}

		slog.Info("Fetch RedHat Definitions", slog.String("version", v), slog.String("name", name))
		bar := progressbar.Default(int64(len(r.Definitions.Definition)))
		for _, def := range r.Definitions.Definition {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "definitions", fmt.Sprintf("%s.json", def.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, def); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch RedHat Tests", slog.String("version", v), slog.String("name", name))
		bar = progressbar.Default(int64(len(r.Tests.RpminfoTest) + len(r.Tests.RpmverifyfileTest) + len(r.Tests.Textfilecontent54Test) + len(r.Tests.UnameTest)))
		for _, test := range r.Tests.RpminfoTest {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "tests", "rpminfo_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, test := range r.Tests.RpmverifyfileTest {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "tests", "rpmverifyfile_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, test := range r.Tests.Textfilecontent54Test {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "tests", "textfilecontent54_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, test := range r.Tests.UnameTest {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "tests", "uname_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch RedHat Objects", slog.String("version", v), slog.String("name", name))
		bar = progressbar.Default(int64(len(r.Objects.RpminfoObject) + 1 + len(r.Objects.Textfilecontent54Object) + 1))
		for _, object := range r.Objects.RpminfoObject {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "objects", "rpminfo_object", fmt.Sprintf("%s.json", object.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, object); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		if r.Objects.RpmverifyfileObject.ID != "" {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "objects", "rpmverifyfile_object", fmt.Sprintf("%s.json", r.Objects.RpmverifyfileObject.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, r.Objects.RpmverifyfileObject); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		}
		_ = bar.Add(1)
		for _, object := range r.Objects.Textfilecontent54Object {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "objects", "textfilecontent54_object", fmt.Sprintf("%s.json", object.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, object); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		if r.Objects.UnameObject.ID != "" {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "objects", "uname_object", fmt.Sprintf("%s.json", r.Objects.UnameObject.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, r.Objects.UnameObject); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		}
		_ = bar.Add(1)
		_ = bar.Close()

		slog.Info("Fetch RedHat States", slog.String("version", v), slog.String("name", name))
		bar = progressbar.Default(int64(len(r.States.RpminfoState) + len(r.States.RpmverifyfileState) + len(r.States.Textfilecontent54State) + len(r.States.UnameState)))
		for _, state := range r.States.RpminfoState {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "states", "rpminfo_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, state); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, state := range r.States.RpmverifyfileState {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "states", "rpmverifyfile_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, state); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, state := range r.States.Textfilecontent54State {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "states", "textfilecontent54_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, state); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, state := range r.States.UnameState {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "states", "uname_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, state); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch RedHat Variables", slog.String("version", v), slog.String("name", name))
		bar = progressbar.Default(1)
		if r.Variables.LocalVariable.ID != "" {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, name, "variables", "local_variable", fmt.Sprintf("%s.json", r.Variables.LocalVariable.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, r.Variables.LocalVariable); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		}
		_ = bar.Add(1)
		_ = bar.Close()
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
