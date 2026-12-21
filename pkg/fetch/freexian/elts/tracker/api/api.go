package api

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const advisoryURL = "https://deb.freexian.com/extended-lts/tracker/data/json"

type options struct {
	advisoryURL string
	dir         string
	retry       int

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
		advisoryURL: advisoryURL,
		dir:         filepath.Join(util.CacheDir(), "fetch", "freexian", "elts", "tracker", "api"),
		retry:       3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Freexian ELTS Tracker API")
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient)).Get(options.advisoryURL)
	if err != nil {
		return errors.Wrap(err, "fetch advisory")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var as advisories
	if err := json.UnmarshalRead(resp.Body, &as); err != nil {
		return errors.Wrap(err, "decode json")
	}

	// An advisory gathers every source package of one ID in one release. Ranging
	// over the packages in name order keeps that order in Packages, and makes the
	// description and scope those of the first package by name, so two fetches of
	// the same JSON write the same files. The Debian bug is the package's own.
	m := make(map[string]map[string]Advisory)
	for _, pkg := range slices.Sorted(maps.Keys(as)) {
		for id, cve := range as[pkg] {
			for code, release := range cve.Release {
				if _, ok := m[code]; !ok {
					m[code] = map[string]Advisory{}
				}
				adv, ok := m[code][id]
				if !ok {
					adv = Advisory{
						ID:          id,
						Description: cve.Description,
						Scope:       cve.Scope,
					}
				}
				p := Package{
					Name:         pkg,
					DebianBug:    cve.DebianBug,
					Status:       release.Status,
					NoDSA:        release.NoDSA,
					NoDSAReason:  release.NoDSAReason,
					Urgency:      release.Urgency,
					FixedVersion: release.FixedVersion,
				}
				for repo, v := range release.Repositories {
					p.Repository = append(p.Repository, Repository{
						Name:    repo,
						Version: v,
					})
				}
				slices.SortFunc(p.Repository, func(a, b Repository) int {
					return cmp.Compare(a.Name, b.Name)
				})
				adv.Packages = append(adv.Packages, p)
				m[code][id] = adv
			}
		}
	}

	for code, advs := range m {
		slog.Info("Fetched Freexian ELTS Advisory", slog.String("codename", code))

		bar := progressbar.Default(int64(len(advs)))
		for _, a := range advs {
			d := "TEMP"
			if strings.HasPrefix(a.ID, "CVE-") {
				splitted, err := util.Split(a.ID, "-", "-")
				if err != nil {
					return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", a.ID)
				}
				if _, err := time.Parse("2006", splitted[1]); err != nil {
					return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", a.ID)
				}
				d = splitted[1]
			}

			p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), code, d, fmt.Sprintf("%s.json", a.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, a); err != nil {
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
