package emb3d

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const baseURL = "https://github.com/mitre/emb3d/raw/refs/heads/main/_data/"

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
		dir:     filepath.Join(util.CacheDir(), "fetch", "mitre", "emb3d"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch MITRE EMB3D")
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))

	if err := options.fetchThreats(client); err != nil {
		return errors.Wrap(err, "fetch threats")
	}

	if err := options.fetchMitigations(client); err != nil {
		return errors.Wrap(err, "fetch mitigations")
	}

	if err := options.fetchProperties(client); err != nil {
		return errors.Wrap(err, "fetch properties")
	}

	if err := util.EnsureWritten(options.dir); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

func (opts options) fetchThreats(client *utilhttp.Client) error {
	u, err := url.JoinPath(opts.baseURL, "threats.json")
	if err != nil {
		return errors.Wrap(err, "join url path")
	}

	resp, err := client.Get(u)
	if err != nil {
		return errors.Wrapf(err, "fetch %s", u)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var ts threats
	if err := json.UnmarshalRead(resp.Body, &ts); err != nil {
		return errors.Wrap(err, "decode json")
	}

	for _, t := range ts.Threats {
		dst, err := utilfilepath.Join(filepath.Join(opts.dir, "raw"), "threats", fmt.Sprintf("%s.json", t.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(dst, t); err != nil {
			return errors.Wrapf(err, "write %s", dst)
		}
	}

	return nil
}

func (opts options) fetchMitigations(client *utilhttp.Client) error {
	u, err := url.JoinPath(opts.baseURL, "mitigations_threat_mappings.json")
	if err != nil {
		return errors.Wrap(err, "join url path")
	}

	resp, err := client.Get(u)
	if err != nil {
		return errors.Wrapf(err, "fetch %s", u)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var ms mitigations
	if err := json.UnmarshalRead(resp.Body, &ms); err != nil {
		return errors.Wrap(err, "decode json")
	}

	for _, m := range ms.Mitigations {
		dst, err := utilfilepath.Join(filepath.Join(opts.dir, "raw"), "mitigations", fmt.Sprintf("%s.json", m.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(dst, m); err != nil {
			return errors.Wrapf(err, "write %s", dst)
		}
	}

	return nil
}

func (opts options) fetchProperties(client *utilhttp.Client) error {
	u, err := url.JoinPath(opts.baseURL, "properties_threat_mappings.json")
	if err != nil {
		return errors.Wrap(err, "join url path")
	}

	resp, err := client.Get(u)
	if err != nil {
		return errors.Wrapf(err, "fetch %s", u)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var ps properties
	if err := json.UnmarshalRead(resp.Body, &ps); err != nil {
		return errors.Wrap(err, "decode json")
	}

	for _, p := range ps.Properties {
		dst, err := utilfilepath.Join(filepath.Join(opts.dir, "raw"), "properties", fmt.Sprintf("%s.json", p.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(dst, p); err != nil {
			return errors.Wrapf(err, "write %s", dst)
		}
	}

	return nil
}
