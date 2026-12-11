package kbuildpackage

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"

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
	dir     string
	retry   int
	offline bool
}

type Option func(*options)

func WithDir(dir string) Option  { return func(o *options) { o.dir = dir } }
func WithRetry(retry int) Option { return func(o *options) { o.retry = retry } }

// WithOffline rebuilds raw evidence from all manifests saved under origin.
func WithOffline() Option { return func(o *options) { o.offline = true } }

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

func Fetch(ctx context.Context, manifest string, opts ...Option) error {
	o := options{dir: filepath.Join(util.CacheDir(), "fetch", "ubuntu", "kbuild-package"), retry: 3}
	for _, opt := range opts {
		opt(&o)
	}
	dir, err := filepath.Abs(o.dir)
	if err != nil {
		return errors.Wrap(err, "resolve output directory")
	}
	o.dir = dir
	rawDir := filepath.Join(o.dir, "raw")
	if _, err := checkDatasetIndex(rawDir); err != nil {
		return err
	}
	origin := filepath.Join(o.dir, "origin")
	if o.offline {
		if manifest != "" {
			return errors.New("offline regeneration uses the manifests saved under origin")
		}
		return rebuild(ctx, origin, rawDir)
	}
	t, err := readTarget(manifest)
	if err != nil {
		return err
	}
	id, err := t.id()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(o.dir), 0755); err != nil {
		return errors.Wrap(err, "create output parent directory")
	}
	stage, err := os.MkdirTemp(filepath.Dir(o.dir), ".ubuntu-kbuild-acquire-")
	if err != nil {
		return errors.Wrap(err, "stage Ubuntu kernel package downloads")
	}
	defer os.RemoveAll(stage)
	store := artifactStore{
		dir:   filepath.Join(origin, "blobs"),
		stage: stage,
		client: utilhttp.NewClient(utilhttp.WithClientRetryMax(o.retry),
			utilhttp.WithClientHTTPClient(utilhttp.SpoolBody(nil))),
	}
	if err := store.acquire(ctx, t); err != nil {
		return err
	}
	saved := filepath.Join(origin, "manifests", id+".json")
	if _, err := os.Stat(saved); err == nil {
		return generateArchived(ctx, origin, rawDir, saved)
	} else if !os.IsNotExist(err) {
		return errors.Wrap(err, "check archived target manifest")
	}
	return generate(ctx, origin, rawDir, id, t, saved)
}

func readTarget(manifest string) (target, error) {
	var t target
	raw, err := os.ReadFile(manifest)
	if err != nil {
		return t, errors.Wrap(err, "read target manifest")
	}
	if err := json.Unmarshal(raw, &t, json.RejectUnknownMembers(true)); err != nil {
		return t, errors.Wrap(err, "decode target manifest")
	}
	return t, t.validate()
}

func (t target) id() (string, error) {
	// The pinned descriptors and packages identify the bytes. URLs record
	// provenance and can change when an artifact moves to another mirror.
	t.Source = artifact{SHA256: strings.ToLower(t.Source.SHA256)}
	t.SignedSource = artifact{SHA256: strings.ToLower(t.SignedSource.SHA256)}
	t.SourceFiles = nil
	packages := make(map[string]artifact, len(t.Packages))
	for name, spec := range t.Packages {
		packages[name] = artifact{SHA256: strings.ToLower(spec.SHA256)}
	}
	t.Packages = packages
	key, err := json.Marshal(t, json.Deterministic(true))
	if err != nil {
		return "", errors.Wrap(err, "encode target manifest key")
	}
	return fmt.Sprintf("%x", sha256.Sum256(key)), nil
}

func rebuild(ctx context.Context, origin, rawDir string) error {
	if _, err := os.Lstat(rawDir); err == nil {
		return errors.Errorf("move existing %s aside before regenerating it", rawDir)
	} else if !os.IsNotExist(err) {
		return errors.Wrap(err, "check raw output directory")
	}
	dir := filepath.Join(origin, "manifests")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errors.Wrap(err, "read archived target manifests")
	}
	stage, err := os.MkdirTemp(filepath.Dir(filepath.Dir(origin)), ".ubuntu-kbuild-rebuild-")
	if err != nil {
		return errors.Wrap(err, "stage raw dataset")
	}
	defer os.RemoveAll(stage)
	stagedRaw := filepath.Join(stage, "raw")
	count := 0
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		if err := generateArchived(ctx, origin, stagedRaw, filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
		count++
	}
	if count == 0 {
		return errors.Errorf("no archived target manifests in %s", dir)
	}
	return errors.Wrap(os.Rename(stagedRaw, rawDir), "publish regenerated raw dataset")
}

func generateArchived(ctx context.Context, origin, rawDir, manifest string) error {
	t, err := readTarget(manifest)
	if err != nil {
		return err
	}
	id, err := t.id()
	if err != nil {
		return err
	}
	if filepath.Base(manifest) != id+".json" {
		return errors.Errorf("archived target manifest %s does not match its build ID", manifest)
	}
	return generate(ctx, origin, rawDir, id, t, "")
}

func generate(ctx context.Context, origin, rawDir, id string, t target, saveTo string) error {
	// Stage on the same filesystem. The build becomes visible only after its tree.
	stage, err := os.MkdirTemp(filepath.Dir(filepath.Dir(origin)), ".ubuntu-kbuild-")
	if err != nil {
		return errors.Wrap(err, "create staging directory")
	}
	defer os.RemoveAll(stage)
	store := artifactStore{dir: filepath.Join(origin, "blobs")}
	b, err := collect(ctx, store, stage, t)
	if err != nil {
		return err
	}
	if saveTo != "" {
		saved, err := saveManifest(saveTo, stage, t)
		if err != nil {
			return err
		}
		if !saved {
			// Use the winning acquisition record if another fetch published it.
			return generateArchived(ctx, origin, rawDir, saveTo)
		}
	}
	if err := os.MkdirAll(rawDir, 0755); err != nil {
		return errors.Wrap(err, "create raw output directory")
	}
	if err := ensureDatasetIndex(rawDir, stage); err != nil {
		return err
	}
	if err := publish(filepath.Join(stage, "tree"), filepath.Join(rawDir, "trees", b.Tree)); err != nil {
		return err
	}
	if err := publish(filepath.Join(stage, "build"), filepath.Join(rawDir, "builds", id)); err != nil {
		return err
	}
	return checkWritten(rawDir)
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

func collect(ctx context.Context, store artifactStore, stage string, t target) (build, error) {
	var b build
	signed, err := store.local(t.SignedSource, "signed.dsc")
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

	dsc, err := store.local(t.Source, "source.dsc")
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

	files, err := sourceInputs(h.Get("Checksums-Sha256"), t)
	if err != nil {
		return b, err
	}
	// dpkg-source resolves archive names from the descriptor's directory.
	dscInStage := filepath.Join(stage, "source.dsc")
	if err := os.Link(dsc, dscInStage); err != nil {
		return b, errors.Wrap(err, "stage source descriptor")
	}
	for name, spec := range files {
		file, err := store.local(spec, name)
		if err != nil {
			return b, err
		}
		if err := os.Link(file, filepath.Join(stage, name)); err != nil {
			return b, errors.Wrapf(err, "stage source file %s", name)
		}
	}
	sourceDir := filepath.Join(stage, "source")
	out, err := exec.CommandContext(ctx, "dpkg-source", "--no-check", "-x", dscInStage, sourceDir).CombinedOutput()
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
	if err := collectPackages(ctx, store, filepath.Join(stage, "build"), t, &b, sh.Get("Source")); err != nil {
		return b, err
	}
	return b, util.Write(filepath.Join(stage, "build", "build.json"), b)
}

func sourceInputs(checksums string, t target) (map[string]artifact, error) {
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
		files[name] = artifact{URL: location, SHA256: fields[i]}
	}
	return files, nil
}

func publish(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0755); err != nil {
		return errors.Wrap(err, "create output section")
	}
	if err := os.Rename(from, to); err != nil {
		if !errors.Is(err, os.ErrExist) && !errors.Is(err, syscall.ENOTEMPTY) {
			return errors.Wrapf(err, "publish %s", to)
		}
		// A retry or another fetch may have published this immutable object.
		info, statErr := os.Lstat(to)
		if statErr != nil || !info.IsDir() {
			return errors.Wrapf(err, "publish %s", to)
		}
		if err := matchPublished(from, to); err != nil {
			return errors.Wrapf(err, "existing raw output %s differs from generated output; move raw aside and regenerate with --offline", to)
		}
	}
	return nil
}

func matchPublished(from, to string) error {
	want, err := os.ReadDir(from)
	if err != nil {
		return errors.Wrapf(err, "list staged directory %s", from)
	}
	have, err := os.ReadDir(to)
	if err != nil {
		return errors.Wrapf(err, "list published directory %s", to)
	}
	if len(want) != len(have) {
		return errors.Errorf("different directory entries in %s", to)
	}
	for i, entry := range want {
		dest := filepath.Join(to, entry.Name())
		source := filepath.Join(from, entry.Name())
		if have[i].Name() != entry.Name() || have[i].Type() != entry.Type() {
			return errors.Errorf("missing or different file type for %s", dest)
		}
		if entry.IsDir() {
			if err := matchPublished(source, dest); err != nil {
				return err
			}
			continue
		}
		if !entry.Type().IsRegular() {
			return errors.Errorf("unexpected file type for %s", dest)
		}
		a, err := os.ReadFile(source)
		if err != nil {
			return errors.Wrapf(err, "read staged file %s", source)
		}
		b, err := os.ReadFile(dest)
		if err != nil {
			return errors.Wrapf(err, "read published file %s", dest)
		}
		if !bytes.Equal(a, b) {
			return errors.Errorf("different contents in %s", dest)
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
