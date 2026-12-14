package vulns

import (
	"bufio"
	"encoding/json/v2"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/filepath"
)

// defaultRepoURL is cloned over git's own protocol rather than downloaded as a
// cgit snapshot, because the web interface of git.kernel.org turns away clients
// that are not browsers.
const defaultRepoURL = "https://git.kernel.org/pub/scm/linux/security/vulns.git"

type options struct {
	dir string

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

func Fetch(opts ...Option) error {
	options := &options{
		repoURL: defaultRepoURL,
		dir:     filepath.Join(util.CacheDir(), "fetch", "linux", "vulns"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Fetch Linux Kernel CNA vulns repository")
	cloneDir, err := os.MkdirTemp("", "vuls-data-update")
	if err != nil {
		return errors.Wrapf(err, "mkdir %s", cloneDir)
	}
	defer os.RemoveAll(cloneDir)

	if output, err := exec.Command("git", "clone", "--depth", "1", options.repoURL, cloneDir).CombinedOutput(); err != nil {
		return errors.Wrapf(err, "git clone --depth 1 %s %s. output:\n%s", options.repoURL, cloneDir, string(output))
	}

	// The CNA moves the files of a CVE it rejects from published to rejected
	// and leaves its record as it was published, so where the files are is
	// what tells the two apart.
	for _, state := range []string{"published", "rejected"} {
		if err := filepath.WalkDir(filepath.Join(cloneDir, "cve", state), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				return nil
			}

			if !strings.HasPrefix(d.Name(), "CVE-") || filepath.Ext(d.Name()) != ".json" {
				return nil
			}

			c, err := read(strings.TrimSuffix(path, ".json"))
			if err != nil {
				return errors.Wrapf(err, "read %s", path)
			}

			splitted, err := util.Split(c.ID, "-", "-")
			if err != nil {
				return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", c.ID)
			}
			if _, err := time.Parse("2006", splitted[1]); err != nil {
				return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", c.ID)
			}

			p, err := utilfilepath.Join(options.dir, state, splitted[1], fmt.Sprintf("%s.json", c.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, c); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}

			return nil
		}); err != nil {
			return errors.Wrapf(err, "walk %s", filepath.Join(cloneDir, "cve", state))
		}
	}

	if err := util.EnsureWritten(options.dir, util.WithRequire("published", "rejected")); err != nil {
		return errors.Wrapf(err, "ensure written %s", options.dir)
	}

	return nil
}

// read reads the record at base.json and the commit files beside it. The
// other files there are left out: .mbox is the announcement made of the
// record, and .cvss, .reference and .message are what the CNA wrote into it.
func read(base string) (CVE, error) {
	f, err := os.Open(fmt.Sprintf("%s.json", base))
	if err != nil {
		return CVE{}, errors.Wrapf(err, "open %s.json", base)
	}
	defer f.Close()

	var r Record
	if err := json.UnmarshalRead(f, &r); err != nil {
		return CVE{}, errors.Wrap(err, "decode json")
	}

	if r.CVEMetadata.ID() != filepath.Base(base) {
		return CVE{}, errors.Errorf("unexpected CVE ID. expected: %q, actual: %q", filepath.Base(base), r.CVEMetadata.ID())
	}
	// ID gives cveId over cveID, so cveID is checked as well, for a record that
	// spells the CVE ID both ways.
	if r.CVEMetadata.CveID != "" && r.CVEMetadata.CveID != filepath.Base(base) {
		return CVE{}, errors.Errorf("unexpected cveID. expected: %q, actual: %q", filepath.Base(base), r.CVEMetadata.CveID)
	}

	sha1, err := readCommits(fmt.Sprintf("%s.sha1", base))
	if err != nil {
		return CVE{}, errors.Wrapf(err, "read %s.sha1", base)
	}

	vulnerable, err := readCommits(fmt.Sprintf("%s.vulnerable", base))
	if err != nil {
		return CVE{}, errors.Wrapf(err, "read %s.vulnerable", base)
	}

	dyad, err := readDyad(fmt.Sprintf("%s.dyad", base))
	if err != nil {
		return CVE{}, errors.Wrapf(err, "read %s.dyad", base)
	}

	return CVE{
		ID:         r.CVEMetadata.ID(),
		Record:     r,
		SHA1:       sha1,
		Vulnerable: vulnerable,
		Dyad:       dyad,
	}, nil
}

// readCommits reads the commits listed one to a line in path. A CVE need not
// have the file, so a missing one lists none.
func readCommits(path string) ([]string, error) {
	bs, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, errors.Wrapf(err, "read %s", path)
	}
	return strings.Fields(string(bs)), nil
}

// readDyad reads the lines of the .dyad file at path, which carry
// <vulnerable version>:<vulnerable commit>:<fixed version>:<fixed commit>,
// leaving out the comments the tool writes about its run. A CVE need not have
// the file, so a missing one has no lines.
func readDyad(path string) ([]Dyad, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, errors.Wrapf(err, "open %s", path)
	}
	defer f.Close()

	var ds []Dyad
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		ss := strings.Split(line, ":")
		if len(ss) != 4 {
			return nil, errors.Errorf("unexpected dyad line format. expected: %q, actual: %q", "<vulnerable version>:<vulnerable commit>:<fixed version>:<fixed commit>", line)
		}
		ds = append(ds, Dyad{
			VulnerableVersion: ss[0],
			VulnerableCommit:  ss[1],
			FixedVersion:      ss[2],
			FixedCommit:       ss[3],
		})
	}
	if err := s.Err(); err != nil {
		return nil, errors.Wrapf(err, "scan %s", path)
	}

	return ds, nil
}
