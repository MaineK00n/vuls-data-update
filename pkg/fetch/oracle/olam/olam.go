package olam

import (
	"compress/bzip2"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://linux.oracle.com/security/oval/com.oracle.olamsa-all.xml.bz2"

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "oracle", "olam"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Oracle Linux Automation Manager")
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(options.baseURL)
	if err != nil {
		return errors.Wrap(err, "fetch advisory")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var root root
	if err := xml.NewDecoder(bzip2.NewReader(resp.Body)).Decode(&root); err != nil {
		return errors.Wrap(err, "decode xml")
	}

	slog.Info("Fetch Oracle Linux Automation Manager Definitions")
	bar := progressbar.Default(int64(len(root.Definitions.Definition)))
	for _, def := range root.Definitions.Definition {
		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "definitions", fmt.Sprintf("%s.json", def.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, def); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
		_ = bar.Add(1)
	}
	_ = bar.Close()

	slog.Info("Fetch Oracle Linux Automation Manager Tests")
	bar = progressbar.Default(int64(len(root.Tests.RpminfoTest) + len(root.Tests.Textfilecontent54Test)))
	for _, test := range root.Tests.RpminfoTest {
		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "tests", "rpminfo_test", fmt.Sprintf("%s.json", test.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, test); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
		_ = bar.Add(1)
	}
	for _, test := range root.Tests.Textfilecontent54Test {
		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "tests", "textfilecontent54_test", fmt.Sprintf("%s.json", test.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, test); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
		_ = bar.Add(1)
	}
	_ = bar.Close()

	slog.Info("Fetch Oracle Linux Automation Manager Objects")
	bar = progressbar.Default(int64(len(root.Objects.RpminfoObject) + len(root.Objects.Textfilecontent54Object)))
	for _, object := range root.Objects.RpminfoObject {
		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "objects", "rpminfo_object", fmt.Sprintf("%s.json", object.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, object); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
		_ = bar.Add(1)
	}
	for _, object := range root.Objects.Textfilecontent54Object {
		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "objects", "textfilecontent54_object", fmt.Sprintf("%s.json", object.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, object); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
		_ = bar.Add(1)
	}
	_ = bar.Close()

	slog.Info("Fetch Oracle Linux Automation Manager States")
	bar = progressbar.Default(int64(len(root.States.RpminfoState) + len(root.States.Textfilecontent54State)))
	for _, state := range root.States.RpminfoState {
		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "states", "rpminfo_state", fmt.Sprintf("%s.json", state.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, state); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
		_ = bar.Add(1)
	}
	for _, state := range root.States.Textfilecontent54State {
		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), "states", "textfilecontent54_state", fmt.Sprintf("%s.json", state.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, state); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
		_ = bar.Add(1)
	}
	_ = bar.Close()

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
