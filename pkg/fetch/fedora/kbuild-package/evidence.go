package kbuildpackage

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	"github.com/cavaliergopher/cpio"
	"github.com/cavaliergopher/rpm"
	"github.com/klauspost/compress/zstd"
	"github.com/pkg/errors"
	"github.com/ulikunitz/xz"
)

type module struct {
	Package string `json:"package"`
	Path    string `json:"path"`
	Role    string `json:"role"`
}

type build struct {
	Distribution string `json:"distribution"`
	OSVersion    string `json:"osVersion"`
	Release      string `json:"release"`
	Architecture string `json:"architecture"`
	Epoch        int    `json:"epoch"`
	Version      string `json:"version"`
	Tree         string `json:"tree"`
	SourceRPM    string `json:"sourceRpm"`
	Inputs       target `json:"inputs"`
}

func generate(ctx context.Context, stage, origin, raw string) error {
	t, err := readTarget(filepath.Join(origin, "manifest.json"))
	if err != nil {
		return err
	}
	id, err := buildID(t)
	if err != nil {
		return err
	}
	work, err := os.MkdirTemp(stage, ".prepare-")
	if err != nil {
		return errors.Wrap(err, "stage RPM payloads")
	}
	defer os.RemoveAll(work)
	blobs := filepath.Join(origin, "blobs")
	if err := prepareSource(ctx, t, blobs, work, filepath.Join(raw, "trees", id)); err != nil {
		return err
	}
	out := filepath.Join(raw, "builds", id)
	if err := os.MkdirAll(out, 0755); err != nil {
		return errors.Wrap(err, "create raw build directory")
	}
	if err := collectEvidence(ctx, t, blobs, out); err != nil {
		return err
	}
	b := build{Distribution: "fedora", OSVersion: fmt.Sprint(t.OSVersion), Release: t.release(),
		Architecture: t.Architecture, Epoch: t.Epoch, Version: t.Version + "-" + t.Release,
		Tree: id, SourceRPM: t.nvr() + ".src.rpm", Inputs: t}
	if err := util.Write(filepath.Join(out, "build.json"), b); err != nil {
		return errors.Wrap(err, "write raw build")
	}
	if err := util.Write(filepath.Join(raw, "index.json"), map[string]any{"schema": 1, "distribution": "fedora"}); err != nil {
		return errors.Wrap(err, "write raw dataset index")
	}
	return util.EnsureWritten(raw, util.WithRequire("index.json", "builds", "trees"))
}

func buildID(t target) (string, error) {
	// Mirror locations belong to provenance rather than RPM identity.
	t.Source = artifact{SHA256: strings.ToLower(t.Source.SHA256)}
	packages := make(map[string]artifact, len(t.Packages))
	for name, a := range t.Packages {
		packages[name] = artifact{SHA256: strings.ToLower(a.SHA256)}
	}
	t.Packages = packages
	data, err := json.Marshal(t, json.Deterministic(true))
	if err != nil {
		return "", errors.Wrap(err, "encode build identity")
	}
	return fmt.Sprintf("%x", sha256.Sum256(data)), nil
}

func inspectRPM(ctx context.Context, t target, blobs string, a artifact, name string, visit func(*cpio.Header, io.Reader) error) error {
	f, err := os.Open(filepath.Join(blobs, strings.ToLower(a.SHA256)))
	if err != nil {
		return errors.Wrapf(err, "open archived %s RPM", name)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return errors.Wrapf(err, "read archived %s RPM", name)
	}
	if !strings.EqualFold(fmt.Sprintf("%x", h.Sum(nil)), a.SHA256) {
		return errors.Errorf("SHA-256 mismatch for archived %s RPM", name)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return errors.Wrap(err, "rewind archived RPM")
	}
	p, err := rpm.Read(f)
	if err != nil {
		return errors.Wrapf(err, "read %s RPM header", name)
	}
	wantName := name
	if name == "source" {
		wantName = "kernel"
		if p.Lead.Type != 1 || p.SourceRPM() != "" {
			return errors.New("expected a kernel source RPM")
		}
	} else if p.Lead.Type != 0 || p.Architecture() != t.Architecture || p.SourceRPM() != t.nvr()+".src.rpm" {
		return errors.Errorf("%s RPM architecture or SOURCERPM does not match %s", name, t.nvr())
	}
	if p.Name() != wantName || p.Epoch() != t.Epoch || p.Version() != t.Version || p.Release() != t.Release {
		return errors.Errorf("%s RPM NEVR does not match the manifest", name)
	}
	if p.PayloadFormat() != "cpio" {
		return errors.Errorf("unsupported %s RPM payload format %q", name, p.PayloadFormat())
	}
	r, closePayload, err := payload(f, p.PayloadCompression())
	if err != nil {
		return errors.Wrapf(err, "decode %s RPM payload", name)
	}
	defer closePayload()
	cr := cpio.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return errors.Wrapf(err, "inspect %s RPM", name)
		}
		entry, err := cr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return errors.Wrapf(err, "read %s RPM payload", name)
		}
		if entry.FileInfo().Mode().IsRegular() {
			if err := visit(entry, cr); err != nil {
				return errors.Wrapf(err, "read %s member %s", name, entry.Name)
			}
		}
	}
	_, err = io.Copy(io.Discard, r)
	return errors.Wrapf(err, "finish %s RPM payload", name)
}

func payload(r io.Reader, format string) (io.Reader, func(), error) {
	switch format {
	case "gzip":
		zr, err := gzip.NewReader(r)
		if err != nil {
			return nil, nil, errors.Wrap(err, "open gzip payload")
		}
		return zr, func() { _ = zr.Close() }, nil
	case "xz":
		xr, err := xz.NewReader(r)
		return xr, func() {}, errors.Wrap(err, "open xz payload")
	case "zstd":
		zr, err := zstd.NewReader(r)
		if err != nil {
			return nil, nil, errors.Wrap(err, "open zstd payload")
		}
		return zr, zr.Close, nil
	default:
		return nil, nil, errors.Errorf("unsupported compression %q", format)
	}
}

func collectEvidence(ctx context.Context, t target, blobs, out string) error {
	evidence := map[string][]byte{}
	modules := map[string][]module{}
	kernel := false
	for _, name := range packageNames {
		a, ok := t.Packages[name]
		if !ok {
			continue
		}
		err := inspectRPM(ctx, t, blobs, a, name, func(entry *cpio.Header, r io.Reader) error {
			original := strings.TrimPrefix(entry.Name, "./")
			member := strings.TrimPrefix(path.Clean(original), "/")
			extraConfig := "usr/src/kernels/" + t.release() + "/.config"
			rpmPath := strings.TrimPrefix(member, "usr/")
			rel, underKernel := strings.CutPrefix(rpmPath, "lib/modules/"+t.release()+"/")
			if name == "kernel-core" && rpmPath == "boot/vmlinuz-"+t.release() {
				kernel = entry.Size > 0
			}
			if name == "kernel-core" && rpmPath == "lib/modules/"+t.release()+"/vmlinuz" {
				kernel = entry.Size > 0
			}
			if underKernel {
				if key, role := moduleKey(name, rel); key != "" {
					modules[key] = append(modules[key], module{Package: name, Path: original, Role: role})
				}
			}
			var key string
			switch {
			case name == "kernel-core" && underKernel && (rel == "config" || rel == "modules.builtin"):
				key = rel
			case name == "kernel-modules-core" && underKernel && rel == "modules.order":
				key = rel
			case name == "kernel-devel" && member == extraConfig:
				key = "devel"
			default:
				return nil
			}
			if entry.Size > 16<<20 {
				return errors.New("oversized config or module list")
			}
			data, err := io.ReadAll(r)
			if err != nil {
				return errors.Wrap(err, "read config or module list")
			}
			if old, ok := evidence[key]; ok && !bytes.Equal(old, data) {
				return errors.Errorf("conflicting %s entries", key)
			}
			evidence[key] = data
			return nil
		})
		if err != nil {
			return err
		}
	}
	if !kernel || len(evidence["config"]) == 0 || len(evidence["modules.order"]) == 0 || evidence["modules.builtin"] == nil {
		return errors.New("missing image, distribution config, modules.order, or modules.builtin")
	}
	if _, ok := t.Packages["kernel-devel"]; ok && !bytes.Equal(evidence["config"], evidence["devel"]) {
		return errors.New("kernel-devel .config differs from the shipped config")
	}
	for v := range strings.FieldsSeq(string(evidence["modules.order"])) {
		key := withoutCompression(path.Clean(v))
		if len(modules[key]) == 0 {
			return errors.Errorf("ordered module %q is absent from the supplied RPMs", v)
		}
	}
	for _, name := range []string{"config", "modules.order", "modules.builtin"} {
		if err := os.WriteFile(filepath.Join(out, name), evidence[name], 0644); err != nil {
			return errors.Wrapf(err, "write %s", name)
		}
	}
	return errors.Wrap(util.Write(filepath.Join(out, "modules.json"), modules), "write RPM module inventory")
}

func moduleKey(name, rel string) (string, string) {
	key := withoutCompression(path.Clean(rel))
	if !strings.HasSuffix(key, ".ko") {
		return "", ""
	}
	switch name {
	case "kernel-modules-internal":
		if internal, ok := strings.CutPrefix(key, "internal/"); ok {
			return "kernel/" + internal, "koji-internal"
		}
		return key, "koji-internal"
	case "kernel-modules", "kernel-modules-core", "kernel-modules-extra":
		return key, "standard-split"
	}
	return "", ""
}

func withoutCompression(p string) string {
	for _, ext := range []string{".xz", ".gz", ".zst"} {
		p = strings.TrimSuffix(p, ext)
	}
	return p
}
