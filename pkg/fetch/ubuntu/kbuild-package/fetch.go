package kbuildpackage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
	"github.com/pkg/errors"
)

const schemaVersion = 1

var packageToken = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*$`)
var osVersionToken = regexp.MustCompile(`^[0-9]{2}\.[0-9]{2}$`)
var versionToken = regexp.MustCompile(`^[0-9][a-zA-Z0-9.+:~\-]*$`)

type artifact struct {
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type target struct {
	Suite        string              `json:"suite"`
	OSVersion    string              `json:"osVersion"`
	Release      string              `json:"release"`
	Architecture string              `json:"architecture"`
	Version      string              `json:"version"`
	Source       artifact            `json:"source"`
	SignedSource artifact            `json:"signedSource"`
	SourceFiles  map[string]string   `json:"sourceFiles,omitempty"`
	Packages     map[string]artifact `json:"packages"`
}

type options struct {
	dir   string
	retry int
}

type Option func(*options)

func WithDir(dir string) Option  { return func(o *options) { o.dir = dir } }
func WithRetry(retry int) Option { return func(o *options) { o.retry = retry } }

type sourceInfo struct {
	Name    string              `json:"name"`
	Version string              `json:"version"`
	DSC     artifact            `json:"dsc"`
	Inputs  map[string]artifact `json:"inputs"`
}

type packageInfo struct {
	Version      string   `json:"version"`
	Architecture string   `json:"architecture"`
	Source       string   `json:"source"`
	Artifact     artifact `json:"artifact"`
}

type build struct {
	Distribution string                 `json:"distribution"`
	Suite        string                 `json:"suite"`
	OSVersion    string                 `json:"osVersion"`
	Release      string                 `json:"release"`
	Architecture string                 `json:"architecture"`
	Version      string                 `json:"version"`
	Image        string                 `json:"image"`
	Tree         string                 `json:"tree"`
	Source       sourceInfo             `json:"source"`
	SignedSource artifact               `json:"signedSource"`
	Packages     map[string]packageInfo `json:"packages"`
}

type dataset struct {
	Schema       int    `json:"schema"`
	Distribution string `json:"distribution"`
}

type downloader struct {
	client *utilhttp.Client
	dir    string
}

func Fetch(ctx context.Context, manifest string, opts ...Option) error {
	o := options{dir: filepath.Join(util.CacheDir(), "fetch", "ubuntu", "kbuild-package"), retry: 3}
	for _, opt := range opts {
		opt(&o)
	}
	raw, err := os.ReadFile(manifest)
	if err != nil {
		return errors.Wrap(err, "read target manifest")
	}
	var t target
	if err := json.Unmarshal(raw, &t, json.RejectUnknownMembers(true)); err != nil {
		return errors.Wrap(err, "decode target manifest")
	}
	if err := t.validate(); err != nil {
		return err
	}
	if _, err := checkDatasetIndex(o.dir); err != nil {
		return err
	}

	if err := os.MkdirAll(o.dir, 0755); err != nil {
		return errors.Wrap(err, "create output directory")
	}
	// Keep staging outside the published raw tree and on the same filesystem.
	stage, err := os.MkdirTemp(filepath.Dir(o.dir), ".ubuntu-kbuild-")
	if err != nil {
		return errors.Wrap(err, "create staging directory")
	}
	defer os.RemoveAll(stage)

	d := downloader{
		client: utilhttp.NewClient(utilhttp.WithClientRetryMax(o.retry),
			utilhttp.WithClientHTTPClient(utilhttp.SpoolBody(nil))),
		dir: filepath.Join(stage, "inputs"),
	}
	if err := os.Mkdir(d.dir, 0755); err != nil {
		return errors.Wrap(err, "create input directory")
	}

	// A build is immutable and its directory is visible to readers only after
	// the source tree and all requested evidence have been published.
	manifestKey, err := json.Marshal(t, json.Deterministic(true))
	if err != nil {
		return errors.Wrap(err, "encode target manifest key")
	}
	id := fmt.Sprintf("%x", sha256.Sum256(manifestKey))
	buildDir := filepath.Join(o.dir, "builds", id)
	if _, err := os.Stat(filepath.Join(buildDir, "build.json")); err == nil {
		if err := ensureDatasetIndex(o.dir, stage); err != nil {
			return err
		}
		return checkWritten(o.dir)
	} else if !os.IsNotExist(err) {
		return errors.Wrap(err, "check existing build")
	}
	b, err := collect(ctx, d, stage, t)
	if err != nil {
		return err
	}
	if err := ensureDatasetIndex(o.dir, stage); err != nil {
		return err
	}
	if err := publish(filepath.Join(stage, "tree"), filepath.Join(o.dir, "trees", b.Tree)); err != nil {
		return err
	}
	if err := publish(filepath.Join(stage, "build"), buildDir); err != nil {
		return err
	}
	return checkWritten(o.dir)
}

func checkWritten(dir string) error {
	return util.EnsureWritten(dir, util.WithRequire("index.json", "builds", "trees"))
}

func checkDatasetIndex(dir string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, errors.Wrap(err, "read dataset index")
	}
	var have dataset
	want := dataset{Schema: schemaVersion, Distribution: "ubuntu"}
	if err := json.Unmarshal(data, &have); err != nil || have != want {
		return false, errors.Errorf("incompatible dataset index in %s", dir)
	}
	return true, nil
}

func ensureDatasetIndex(dir, stage string) error {
	if exists, err := checkDatasetIndex(dir); err != nil || exists {
		return err
	}
	temp := filepath.Join(stage, "index.json")
	if err := util.Write(temp, dataset{Schema: schemaVersion, Distribution: "ubuntu"}); err != nil {
		return errors.Wrap(err, "write dataset index")
	}
	// Install a missing index without replacing one published by another fetch.
	if err := os.Link(temp, filepath.Join(dir, "index.json")); err != nil {
		if !os.IsExist(err) {
			return errors.Wrap(err, "publish dataset index")
		}
		exists, err := checkDatasetIndex(dir)
		if err != nil {
			return err
		}
		if !exists {
			return errors.Errorf("dataset index disappeared in %s", dir)
		}
	}
	return nil
}

func (t target) validate() error {
	if !packageToken.MatchString(t.Suite) || !osVersionToken.MatchString(t.OSVersion) || !packageToken.MatchString(t.Release) ||
		!packageToken.MatchString(t.Architecture) || !versionToken.MatchString(t.Version) {
		return errors.New("invalid Ubuntu suite, kernel release, architecture, or package version")
	}
	for _, prefix := range []string{"linux-image-", "linux-image-unsigned-", "linux-modules-"} {
		if _, ok := t.Packages[prefix+t.Release]; !ok {
			return errors.Errorf("missing package %s%s", prefix, t.Release)
		}
	}
	for n := range t.Packages {
		isModulePackage := packageToken.MatchString(n) && strings.HasPrefix(n, "linux-modules-") && strings.HasSuffix(n, t.Release)
		if n != "linux-image-"+t.Release && n != "linux-image-unsigned-"+t.Release &&
			n != "linux-buildinfo-"+t.Release && n != "linux-headers-"+t.Release && !isModulePackage {
			return errors.Errorf("package %q does not belong to target release %q", n, t.Release)
		}
	}
	return nil
}

func (d downloader) get(ctx context.Context, a artifact, name string) (string, error) {
	u, err := url.Parse(a.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return "", errors.Errorf("invalid artifact URL for %s", name)
	}
	want, err := hex.DecodeString(a.SHA256)
	if err != nil || len(want) != sha256.Size {
		return "", errors.Errorf("invalid SHA-256 for %s", name)
	}
	req, err := utilhttp.NewRequest(http.MethodGet, a.URL, utilhttp.WithRequestHeader(http.Header{"Accept-Encoding": {"identity"}}))
	if err != nil {
		return "", errors.Wrapf(err, "request %s", name)
	}
	resp, err := d.client.Do(req.WithContext(ctx))
	if err != nil {
		return "", errors.Wrapf(err, "download %s", name)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", errors.Errorf("download %s: HTTP %d", name, resp.StatusCode)
	}
	dest := filepath.Join(d.dir, name)
	out, err := os.Create(dest)
	if err != nil {
		return "", errors.Wrapf(err, "create %s", name)
	}
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, h), resp.Body)
	closeErr := out.Close()
	if copyErr != nil {
		return "", errors.Wrapf(copyErr, "download %s", name)
	}
	if closeErr != nil {
		return "", errors.Wrapf(closeErr, "close %s", name)
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return "", errors.Errorf("SHA-256 mismatch for %s", name)
	}
	return dest, nil
}

func control(data []byte) (textproto.MIMEHeader, error) {
	s := strings.ReplaceAll(string(data), "\r\n", "\n")
	if strings.HasPrefix(s, "-----BEGIN PGP SIGNED MESSAGE-----") {
		_, s, _ = strings.Cut(s, "\n\n")
		s, _, _ = strings.Cut(s, "\n-----BEGIN PGP SIGNATURE-----")
	}
	h, err := textproto.NewReader(bufio.NewReader(strings.NewReader(strings.TrimSpace(s) + "\n\n"))).ReadMIMEHeader()
	return h, errors.Wrap(err, "decode Debian control fields")
}

func getControl(file string) (textproto.MIMEHeader, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, errors.Wrap(err, "read Debian control file")
	}
	return control(data)
}

func collect(ctx context.Context, d downloader, stage string, t target) (build, error) {
	var b build
	signed, err := d.get(ctx, t.SignedSource, "signed.dsc")
	if err != nil {
		return b, err
	}
	sh, err := getControl(signed)
	if err != nil {
		return b, err
	}
	image := "linux-image-" + t.Release
	unsigned := "linux-image-unsigned-" + t.Release
	deps := sh.Get("Build-Depends-Arch") + "," + sh.Get("Build-Depends")
	pin := regexp.MustCompile(`(?:^|[,|])\s*` + regexp.QuoteMeta(unsigned) + `\s*\(\s*=\s*` + regexp.QuoteMeta(t.Version) + `\s*\)`)
	if sh.Get("Version") != t.Version || !packageToken.MatchString(sh.Get("Source")) || !pin.MatchString(deps) {
		return b, errors.Errorf("signed source does not pin %s at %s", unsigned, t.Version)
	}

	dsc, err := d.get(ctx, t.Source, "source.dsc")
	if err != nil {
		return b, err
	}
	h, err := getControl(dsc)
	if err != nil {
		return b, err
	}
	source := h.Get("Source")
	if !packageToken.MatchString(source) || h.Get("Version") != t.Version {
		return b, errors.Errorf("unexpected source name or version in %s", dsc)
	}

	files, err := sourceInputs(ctx, d, h.Get("Checksums-Sha256"), t)
	if err != nil {
		return b, err
	}
	sourceDir := filepath.Join(stage, "source")
	out, err := exec.CommandContext(ctx, "dpkg-source", "--no-check", "-x", dsc, sourceDir).CombinedOutput()
	if err != nil {
		return b, errors.Wrapf(err, "unpack Ubuntu source: %s", out)
	}
	tree, err := writeTree(sourceDir, filepath.Join(stage, "tree"), t.Version)
	if err != nil {
		return b, err
	}

	b = build{Distribution: "ubuntu", Suite: t.Suite, OSVersion: t.OSVersion, Release: t.Release, Version: t.Version,
		Architecture: t.Architecture, Image: image, Tree: tree, SignedSource: t.SignedSource,
		Source:   sourceInfo{Name: source, Version: t.Version, DSC: t.Source, Inputs: files},
		Packages: make(map[string]packageInfo, len(t.Packages))}
	if err := collectPackages(ctx, d, filepath.Join(stage, "build"), t, &b, sh.Get("Source")); err != nil {
		return b, err
	}
	return b, util.Write(filepath.Join(stage, "build", "build.json"), b)
}

func sourceInputs(ctx context.Context, d downloader, checksums string, t target) (map[string]artifact, error) {
	fields := strings.Fields(checksums)
	if len(fields) == 0 || len(fields)%3 != 0 {
		return nil, errors.New("missing or malformed source Checksums-Sha256")
	}
	files := make(map[string]artifact)
	for i := 0; i < len(fields); i += 3 {
		name := fields[i+2]
		if !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+_~\-]*\.(gz|xz|bz2|zst)$`).MatchString(name) {
			return nil, errors.Errorf("unexpected source filename %q", name)
		}
		if _, ok := files[name]; ok {
			return nil, errors.Errorf("duplicate source filename %q", name)
		}
		u, err := url.Parse(t.Source.URL)
		if err != nil {
			return nil, errors.Wrap(err, "parse source URL")
		}
		location := u.ResolveReference(&url.URL{Path: name}).String()
		if override := t.SourceFiles[name]; override != "" {
			location = override
		}
		a := artifact{URL: location, SHA256: fields[i]}
		if _, err := d.get(ctx, a, name); err != nil {
			return nil, err
		}
		files[name] = a
	}
	return files, nil
}

func publish(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0755); err != nil {
		return errors.Wrap(err, "create output section")
	}
	if err := os.Rename(from, to); err != nil {
		// Another invocation can have published the same immutable object.
		if st, statErr := os.Stat(to); statErr != nil || !st.IsDir() {
			return errors.Wrapf(err, "publish %s", to)
		}
	}
	return nil
}

func sourceField(s, name, version string) bool {
	return s == name || s == name+" ("+version+")"
}

func keys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func modulePath(p string) string {
	p = path.Clean(p)
	for _, suffix := range []string{".xz", ".zst", ".gz"} {
		p = strings.TrimSuffix(p, suffix)
	}
	return p
}
