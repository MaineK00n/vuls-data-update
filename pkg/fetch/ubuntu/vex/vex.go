package vex

import (
	"archive/tar"
	"encoding/json/v2"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
	utilxz "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/xz"
)

const (
	dataURL = "https://security-metadata.canonical.com/vex/vex-all.tar.xz"

	// idPrefix is what the @id of every document starts with. The rest names
	// the document's file under the directory, without .json.
	idPrefix = "https://github.com/canonical/ubuntu-security-notices/blob/main/vex/"
)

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "ubuntu", "vex"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Ubuntu OpenVEX")
	// A response cut off partway through its body, as by an HTTP/2 stream
	// error or a connection reset, would fail the fetch where the archive is
	// read, out of reach of the retries. The archive, some tens of megabytes,
	// is written whole to a temporary file first, which has such a cut retried
	// like a request that got no response.
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(utilhttp.SpoolBody(options.httpClient))).Get(options.dataURL)
	if err != nil {
		return errors.Wrap(err, "fetch vex data")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	r, err := utilxz.NewReader(resp.Body)
	if err != nil {
		return errors.Wrap(err, "create xz reader")
	}

	// written maps each name written to the tar entry it came from.
	written := make(map[string]string)
	tr := tar.NewReader(r)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.Wrap(err, "next tar reader")
		}

		if hdr.FileInfo().IsDir() || filepath.Ext(hdr.Name) != ".json" {
			continue
		}

		var vex VEX
		if err := json.UnmarshalRead(tr, &vex); err != nil {
			return errors.Wrapf(err, "decode json %s", hdr.Name)
		}

		id := vex.ID
		if id == "" && vex.Metadata != nil {
			// A document of Ubuntu's older shape holds its @id in metadata.
			id = vex.Metadata.ID
		}
		// A name that is not a clean relative path, or that already ends in
		// .json, would write the document somewhere other than its own file,
		// or over another document, so it fails the fetch.
		name, ok := strings.CutPrefix(id, idPrefix)
		if !ok || name == "." || !fs.ValidPath(name) || strings.HasSuffix(name, ".json") {
			return errors.Errorf("unexpected @id format in %s. expected: %q, actual: %q", hdr.Name, idPrefix+"<path without .json>", id)
		}
		if prev, ok := written[name]; ok {
			return errors.Errorf("unexpected @id in %s. expected: an @id no other document has, actual: %q, also in %s", hdr.Name, id, prev)
		}
		written[name] = hdr.Name

		p, err := utilfilepath.Join(options.dir, fmt.Sprintf("%s.json", name))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, vex); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
	}

	// The tar reader stops at the end of the archive. Reading the xz stream to
	// its end is what makes a stream cut off or damaged after it an error.
	if _, err := io.Copy(io.Discard, r); err != nil {
		return errors.Wrap(err, "read the rest of the xz stream")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}
