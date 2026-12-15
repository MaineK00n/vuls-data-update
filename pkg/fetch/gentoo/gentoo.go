package gentoo

import (
	"encoding/xml"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/errors"
	"github.com/schollz/progressbar/v3"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
)

const defaultRepoURL = "https://anongit.gentoo.org/git/data/glsa.git"

type options struct {
	dir   string
	retry int

	// repoURL is only ever set by WithRepoURL, which lives in export_test.go
	// and is therefore absent from the production build.
	repoURL string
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
		repoURL: defaultRepoURL,
		dir:     filepath.Join(util.CacheDir(), "fetch", "gentoo"),
		retry:   3,
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Gentoo Linux")

	cloneDir, err := os.MkdirTemp("", "vuls-data-update")
	if err != nil {
		return errors.Wrapf(err, "mkdir %s", cloneDir)
	}
	defer os.RemoveAll(cloneDir)

	if err := exec.Command("git", "clone", "--depth", "1", options.repoURL, cloneDir).Run(); err != nil {
		return errors.Wrapf(err, "git clone --depth 1 %s %s", options.repoURL, cloneDir)
	}

	var as []GLSA
	if err := filepath.WalkDir(cloneDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return errors.WithStack(err)
		}

		if d.IsDir() {
			return nil
		}

		if !strings.HasSuffix(path, ".xml") {
			return nil
		}

		f, err := os.Open(path)
		if err != nil {
			return errors.Wrapf(err, "open %s", path)
		}
		defer f.Close()

		var a GLSA
		if err := xml.NewDecoder(f).Decode(&a); err != nil {
			return errors.Wrap(err, "decode xml")
		}

		as = append(as, a)

		return nil
	}); err != nil {
		return errors.Wrapf(err, "walk %s", cloneDir)
	}

	bar := progressbar.Default(int64(len(as)))
	for _, a := range as {
		splitted, err := util.Split(a.ID, "-")
		if err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "yyyymm-\\d{2,}", a.ID)
		}
		if _, err := time.Parse("200601", splitted[0]); err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "yyyymm-\\d{2,}", a.ID)
		}

		p, err := utilfilepath.Join(filepath.Join(options.dir, "raw"), splitted[0][:4], fmt.Sprintf("GLSA-%s.json", a.ID))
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
