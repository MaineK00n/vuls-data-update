package v1

import (
	"archive/tar"
	"compress/gzip"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURL = "https://security.access.redhat.com/data/archive/oval_v1_20230706.tar.gz"

type options struct {
	dataURL string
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
		dataURL: dataURL,
		dir:     filepath.Join(util.CacheDir(), "fetch", "redhat", "oval", "v1"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch RedHat OVALv1")
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(options.dataURL)
	if err != nil {
		return errors.Wrap(err, "fetch archive ovalv1")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	gr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return errors.Wrap(err, "open archive as gzip")
	}
	defer gr.Close()

	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.Wrap(err, "next tar reader")
		}

		if hdr.FileInfo().IsDir() {
			continue
		}

		if !strings.HasPrefix(filepath.Base(hdr.Name), "com.redhat.rhsa-RHEL") {
			continue
		}

		v := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(hdr.Name), "com.redhat.rhsa-RHEL"), ".xml")

		var root root
		if err := xml.NewDecoder(tr).Decode(&root); err != nil {
			return errors.Wrap(err, "decode oval")
		}

		slog.Info("Fetch RedHat Definitions", slog.String("version", v))
		bar := progressbar.Default(int64(len(root.Definitions.Definition)))
		for _, def := range root.Definitions.Definition {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "definitions", fmt.Sprintf("%s.json", def.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, def); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch RedHat Tests", slog.String("version", v))
		bar = progressbar.Default(int64(len(root.Tests.RpminfoTest) + len(root.Tests.UnameTest) + len(root.Tests.Textfilecontent54Test) + len(root.Tests.RpmverifyfileTest)))
		for _, test := range root.Tests.RpminfoTest {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "tests", "rpminfo_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, test := range root.Tests.UnameTest {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "tests", "uname_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, test := range root.Tests.Textfilecontent54Test {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "tests", "textfilecontent54_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, test := range root.Tests.RpmverifyfileTest {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "tests", "rpmverifyfile_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch RedHat Objects", slog.String("version", v))
		bar = progressbar.Default(int64(len(root.Objects.RpminfoObject) + 1 + len(root.Objects.Textfilecontent54Object) + 1))
		for _, object := range root.Objects.RpminfoObject {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "objects", "rpminfo_object", fmt.Sprintf("%s.json", object.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, object); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		if root.Objects.UnameObject.ID != "" {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "objects", "uname_object", fmt.Sprintf("%s.json", root.Objects.UnameObject.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, root.Objects.UnameObject); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		}
		_ = bar.Add(1)
		for _, object := range root.Objects.Textfilecontent54Object {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "objects", "textfilecontent54_object", fmt.Sprintf("%s.json", object.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, object); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		if root.Objects.RpmverifyfileObject.ID != "" {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "objects", "rpmverifyfile_object", fmt.Sprintf("%s.json", root.Objects.RpmverifyfileObject.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, root.Objects.RpmverifyfileObject); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		}
		_ = bar.Add(1)
		_ = bar.Close()

		slog.Info("Fetch RedHat States", slog.String("version", v))
		bar = progressbar.Default(int64(len(root.States.RpminfoState) + len(root.States.UnameState) + len(root.States.Textfilecontent54State) + len(root.States.RpmverifyfileState)))
		for _, state := range root.States.RpminfoState {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "states", "rpminfo_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, state); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, state := range root.States.UnameState {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "states", "uname_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, state); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, state := range root.States.Textfilecontent54State {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "states", "textfilecontent54_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, state); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		for _, state := range root.States.RpmverifyfileState {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "states", "rpmverifyfile_state", fmt.Sprintf("%s.json", state.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, state); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch RedHat Variables", slog.String("version", v))
		bar = progressbar.Default(1)
		if root.Variables.LocalVariable.ID != "" {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), v, "variables", "local_variable", fmt.Sprintf("%s.json", root.Variables.LocalVariable.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, root.Variables.LocalVariable); err != nil {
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
