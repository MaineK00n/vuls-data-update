package oval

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

const dataURL = "https://github.com/microsoft/AzureLinuxVulnerabilityData/archive/refs/heads/main.tar.gz"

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "microsoft", "azure", "oval"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Azure Linux OVAL")
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(options.dataURL)
	if err != nil {
		return errors.Wrap(err, "fetch")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	gr, err := gzip.NewReader(resp.Body)
	if err != nil {
		return errors.Wrap(err, "create gzip reader")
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

		if hdr.FileInfo().IsDir() || filepath.Ext(hdr.Name) != ".xml" {
			continue
		}

		var root root
		if err := xml.NewDecoder(tr).Decode(&root); err != nil {
			return errors.Wrap(err, "decode xml")
		}

		var t, v string
		switch {
		case strings.HasPrefix(filepath.Base(hdr.Name), "azurelinux-"):
			t = "azurelinux"
			v = strings.TrimPrefix(strings.TrimSuffix(filepath.Base(hdr.Name), "-oval.xml"), "azurelinux-")
		case strings.HasPrefix(filepath.Base(hdr.Name), "cbl-mariner-"):
			t = "cbl-mariner"
			v = strings.TrimPrefix(strings.TrimSuffix(filepath.Base(hdr.Name), "-oval.xml"), "cbl-mariner-")
		default:
			return errors.Errorf("unexpected oval file name. expected: %q, actual: %q", []string{"azurelinux-<version>-oval.xml", "cbl-mariner-<version>-oval.xml"}, filepath.Base(hdr.Name))
		}

		slog.Info("Fetch OVAL", slog.String("type", t), slog.String("version", v))

		slog.Info("Fetch Definitions", slog.String("type", t), slog.String("version", v))
		bar := progressbar.Default(int64(len(root.Definitions.Definition)))
		for _, def := range root.Definitions.Definition {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), t, v, "definitions", fmt.Sprintf("%s.json", def.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, def); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch Tests", slog.String("type", t), slog.String("version", v))
		bar = progressbar.Default(int64(len(root.Tests.RpminfoTest)))
		for _, test := range root.Tests.RpminfoTest {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), t, v, "tests", "rpminfo_test", fmt.Sprintf("%s.json", test.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, test); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch Objects", slog.String("type", t), slog.String("version", v))
		bar = progressbar.Default(int64(len(root.Objects.RpminfoObject)))
		for _, object := range root.Objects.RpminfoObject {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), t, v, "objects", "rpminfo_object", fmt.Sprintf("%s.json", object.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, object); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
			_ = bar.Add(1)
		}
		_ = bar.Close()

		slog.Info("Fetch States", slog.String("type", t), slog.String("version", v))
		bar = progressbar.Default(int64(len(root.States.RpminfoState)))
		for _, state := range root.States.RpminfoState {
			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), t, v, "states", "rpminfo_state", fmt.Sprintf("%s.json", state.ID))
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

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
