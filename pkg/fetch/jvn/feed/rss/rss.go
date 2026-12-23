package rss

import (
	"encoding/json/v2"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"

	jvnutil "github.com/MaineK00n/vuls-data-update/pkg/fetch/jvn/feed/util"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

const dataURL = "https://jvndb.jvn.jp/%s/feed/checksum.txt"

type options struct {
	lang     string
	dir      string
	dirGiven bool // WithDir was given, so WithLang leaves dir alone
	retry    int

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
	opts.dirGiven = true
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

type langOption string

func (l langOption) apply(opts *options) {
	opts.lang = string(l)
	if !opts.dirGiven {
		opts.dir = filepath.Join(util.CacheDir(), "fetch", "jvn", "feed", "rss", string(l))
	}
}

// WithLang picks the language of the feeds: "ja", the default, or "en". Unless
// WithDir is given, the output goes to that language's default directory,
// <CacheDir>/fetch/jvn/feed/rss/<lang>.
func WithLang(lang string) Option {
	return langOption(lang)
}

func Fetch(opts ...Option) error {
	options := &options{
		lang:  "ja",
		dir:   filepath.Join(util.CacheDir(), "fetch", "jvn", "feed", "rss", "ja"),
		retry: 3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	switch options.lang {
	case "ja", "en":
	default:
		return errors.Errorf("unexpected lang. expected: %q, actual: %q", []string{"ja", "en"}, options.lang)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch JVNDB RSS", slog.String("lang", options.lang))
	resp, err := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient), utilhttp.WithClientCheckRetry(jvnutil.CheckRetry)).Get(fmt.Sprintf(dataURL, options.lang))
	if err != nil {
		return errors.Wrap(err, "get checksum")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, resp.Body)
		return errors.Errorf("error response with status code %d", resp.StatusCode)
	}

	var cs []checksum
	if err := json.UnmarshalRead(resp.Body, &cs); err != nil {
		return errors.Wrap(err, "decode json")
	}

	var filtered []checksum
	for _, c := range cs {
		if strings.HasPrefix(c.Filename, "jvndb") && !strings.Contains(c.Filename, "_detail_") {
			filtered = append(filtered, c)
		}
	}

	slices.SortFunc(filtered, func(a, b checksum) int {
		at, aerr := time.Parse("2006/01/02 15:04:05", a.LastModified)
		bt, berr := time.Parse("2006/01/02 15:04:05", b.LastModified)
		if aerr != nil && berr != nil {
			return 0
		}
		if aerr != nil || at.Before(bt) {
			return +1
		}
		if berr != nil || at.After(bt) {
			return -1
		}
		return 0
	})

	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(options.retry), utilhttp.WithClientHTTPClient(options.httpClient))

	advisories := make(map[string]Item)
	for _, c := range filtered {
		slog.Info("Fetch JVNDB RSS Feed", slog.String("feed", c.Filename))

		items, err := func() ([]Item, error) {
			resp, err := client.Get(c.URL)
			if err != nil {
				return nil, errors.Wrap(err, "fetch jvndb rss")
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				_, _ = io.Copy(io.Discard, resp.Body)
				return nil, errors.Errorf("error response with status code %d", resp.StatusCode)
			}

			var root root
			if err := xml.NewDecoder(resp.Body).Decode(&root); err != nil {
				return nil, errors.Wrap(err, "decode xml")
			}

			return root.Item, nil
		}()
		if err != nil {
			return errors.Wrap(err, "fetch")
		}

		// Feeds are read newest first, so an item already held comes from a
		// newer feed. It is replaced only by an item modified strictly later;
		// modified is optional in JVNRSS, and without it on either side the
		// newer feed's item stays.
		for _, i := range items {
			if ii, ok := advisories[i.Identifier]; ok {
				if ii.Modified == "" || i.Modified == "" {
					continue
				}
				held, err := parseModified(ii.Modified)
				if err != nil {
					return errors.Wrapf(err, "parse modified of %s", ii.Identifier)
				}
				t, err := parseModified(i.Modified)
				if err != nil {
					return errors.Wrapf(err, "parse modified of %s", i.Identifier)
				}
				if !t.After(held) {
					continue
				}
			}
			advisories[i.Identifier] = i
		}
	}

	// A single JPCERT-AT alert is referenced by many advisories, so cache the
	// fetched title per URL to avoid refetching.
	certTitles := make(map[string]string)

	bar := progressbar.Default(int64(len(advisories)))
	for _, a := range advisories {
		for i, ref := range a.References {
			// Trim once so the cache key, fetch target, and error context all use
			// the same canonical URL. Only JPCERT-AT alert pages ("/at/") carry a
			// fetchable title; other cited JPCERT reference types (weekly reports,
			// press releases) are skipped by IsAlertURL.
			u := strings.TrimSpace(ref.Text)
			if ref.Source != "JPCERT-AT" || !jvnutil.IsAlertURL(u) {
				continue
			}
			title, ok := certTitles[u]
			if !ok {
				t, err := jvnutil.FetchTitle(client, u)
				if err != nil {
					return errors.Wrapf(err, "fetch JPCERT-AT title %s", u)
				}
				title = t
				certTitles[u] = title
			}
			a.References[i].FetchedTitle = title
		}

		splitted, err := util.Split(a.Identifier, "-", "-")
		if err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "JVNDB-yyyy-\\d{6}", a.Identifier)
		}
		if _, err := time.Parse("2006", splitted[1]); err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "JVNDB-yyyy-\\d{6}", a.Identifier)
		}
		p, err := utilfilepath.Join(options.dir, splitted[1], fmt.Sprintf("%s.json", a.Identifier))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, a); err != nil {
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

// parseModified parses dcterms:modified, a W3CDTF date and time. JVNDB writes
// it to the minute (2021-12-17T18:29+09:00); W3CDTF also allows seconds.
func parseModified(s string) (time.Time, error) {
	layouts := []string{"2006-01-02T15:04Z07:00", time.RFC3339}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, errors.Errorf("unexpected modified format. expected: %q, actual: %q", layouts, s)
}
