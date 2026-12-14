package kbuildpackage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
	"github.com/pkg/errors"
)

type artifact struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type sourcePlan struct {
	Tarball    string   `json:"tarball"`
	SpecSHA256 string   `json:"specSha256"`
	Patches    []string `json:"patches"`
	Copy       []string `json:"copy"`
}

type target struct {
	OSVersion    int                 `json:"osVersion"`
	Epoch        int                 `json:"epoch"`
	Version      string              `json:"version"`
	Release      string              `json:"release"`
	Architecture string              `json:"architecture"`
	Source       artifact            `json:"source"`
	Preparation  sourcePlan          `json:"sourcePreparation"`
	Packages     map[string]artifact `json:"packages"`
}

var coordinate = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_+.~]*$`)
var sourceFilename = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.+-]*$`)

var packageNames = []string{
	"kernel", "kernel-core", "kernel-devel", "kernel-modules", "kernel-modules-core",
	"kernel-modules-extra", "kernel-modules-extra-matched", "kernel-modules-internal",
}

func (t target) nvr() string     { return "kernel-" + t.Version + "-" + t.Release }
func (t target) release() string { return t.Version + "-" + t.Release + "." + t.Architecture }

// Fetch archives one target and generates its raw dataset in a new directory.
func Fetch(ctx context.Context, manifest, dir string) error {
	t, err := readTarget(manifest)
	if err != nil {
		return err
	}
	stage, err := stageBeside(dir, dir)
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)

	origin := filepath.Join(stage, "origin")
	blobs := filepath.Join(origin, "blobs")
	if err := os.MkdirAll(blobs, 0755); err != nil {
		return errors.Wrap(err, "create archive directory")
	}
	client := utilhttp.NewClient(utilhttp.WithClientRetryMax(3), utilhttp.WithClientHTTPClient(utilhttp.SpoolBody(nil)))
	if err := download(ctx, client, t.Source, blobs); err != nil {
		return errors.Wrap(err, "archive source RPM")
	}
	for _, name := range packageNames {
		if a, ok := t.Packages[name]; ok {
			if err := download(ctx, client, a, blobs); err != nil {
				return errors.Wrapf(err, "archive %s", name)
			}
		}
	}
	if err := util.Write(filepath.Join(origin, "manifest.json"), t); err != nil {
		return errors.Wrap(err, "archive Fedora manifest")
	}
	if err := generate(ctx, stage, origin, filepath.Join(stage, "raw")); err != nil {
		return err
	}
	if err := os.Chmod(stage, 0755); err != nil {
		return errors.Wrap(err, "set dataset permissions")
	}
	return publish(stage, dir)
}

// Rebuild generates a missing raw dataset from an existing origin directory.
func Rebuild(ctx context.Context, dir string) error {
	raw := filepath.Join(dir, "raw")
	stage, err := stageBeside(raw, dir)
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	staged := filepath.Join(stage, "raw")
	if err := generate(ctx, stage, filepath.Join(dir, "origin"), staged); err != nil {
		return err
	}
	return publish(staged, raw)
}

func stageBeside(dest, dataset string) (string, error) {
	if err := requireMissing(dest); err != nil {
		return "", err
	}
	root, err := filepath.Abs(dataset)
	if err != nil {
		return "", errors.Wrap(err, "resolve dataset location")
	}
	parent := filepath.Dir(root)
	if err := os.MkdirAll(parent, 0755); err != nil {
		return "", errors.Wrap(err, "create output parent")
	}
	stage, err := os.MkdirTemp(parent, ".fedora-kbuild-")
	return stage, errors.Wrap(err, "create staging directory")
}

func publish(stage, dest string) error {
	if err := requireMissing(dest); err != nil {
		return err
	}
	return errors.Wrapf(os.Rename(stage, dest), "publish %s", dest)
}

func requireMissing(dest string) error {
	if _, err := os.Lstat(dest); err == nil {
		return errors.Errorf("output %s already exists; use a new location or move it aside", dest)
	} else if !os.IsNotExist(err) {
		return errors.Wrapf(err, "check output %s", dest)
	}
	return nil
}

func readTarget(name string) (target, error) {
	var t target
	data, err := os.ReadFile(name)
	if err != nil {
		return t, errors.Wrap(err, "read manifest")
	}
	if err := json.Unmarshal(data, &t, json.RejectUnknownMembers(true)); err != nil {
		return t, errors.Wrap(err, "decode manifest")
	}
	if t.OSVersion <= 0 || t.Epoch < 0 || !coordinate.MatchString(t.Version) ||
		!coordinate.MatchString(t.Release) || !coordinate.MatchString(t.Architecture) ||
		!strings.HasSuffix(t.Release, ".fc"+strconv.Itoa(t.OSVersion)) {
		return t, errors.New("invalid Fedora version, RPM coordinates, or architecture")
	}
	for _, name := range []string{"kernel-core", "kernel-modules", "kernel-modules-core", "kernel-modules-extra"} {
		if _, ok := t.Packages[name]; !ok {
			return t, errors.Errorf("missing %s RPM", name)
		}
	}
	for name, a := range t.Packages {
		if !slices.Contains(packageNames, name) || !validDigest(a.SHA256) {
			return t, errors.Errorf("unsupported RPM or invalid SHA-256 for %s", name)
		}
	}
	p := t.Preparation
	if !validDigest(t.Source.SHA256) || !validDigest(p.SpecSHA256) || !strings.HasSuffix(p.Tarball, ".tar.xz") {
		return t, errors.New("invalid SRPM or source preparation")
	}
	names := map[string]bool{"kernel.spec": true}
	for _, name := range slices.Concat([]string{p.Tarball}, p.Copy, p.Patches) {
		if !sourceFilename.MatchString(name) || names[name] {
			return t, errors.Errorf("invalid or duplicate SRPM member %q", name)
		}
		names[name] = true
	}
	return t, nil
}

func validDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

func download(ctx context.Context, client *utilhttp.Client, a artifact, dest string) error {
	name := filepath.Join(dest, strings.ToLower(a.SHA256))
	if _, err := os.Stat(name); err == nil {
		return nil // The staging directory is private and only stores checked blobs.
	} else if !os.IsNotExist(err) {
		return errors.Wrap(err, "check staged blob")
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return errors.Errorf("invalid artifact URL %q", a.URL)
	}
	req, err := utilhttp.NewRequest(http.MethodGet, a.URL, utilhttp.WithRequestHeader(http.Header{"Accept-Encoding": {"identity"}}))
	if err != nil {
		return errors.Wrap(err, "create RPM request")
	}
	res, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return errors.Wrap(err, "download RPM")
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.Errorf("download %s: HTTP %d", a.URL, res.StatusCode)
	}
	f, err := os.Create(name)
	if err != nil {
		return errors.Wrap(err, "stage RPM")
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(f, h), res.Body)
	closeErr := f.Close()
	if copyErr != nil {
		return errors.Wrap(copyErr, "copy RPM")
	}
	if closeErr != nil {
		return errors.Wrap(closeErr, "close RPM")
	}
	if !strings.EqualFold(fmt.Sprintf("%x", h.Sum(nil)), a.SHA256) {
		return errors.Errorf("SHA-256 mismatch for %s", a.URL)
	}
	return nil
}
