package kbuildpackage

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	"github.com/pkg/errors"
)

type module struct {
	Package string `json:"package"`
	Path    string `json:"path"`
}

type evidence struct {
	configs map[string][]byte
	order   []byte
	builtin []byte
	modules map[string][]module
	image   bool
}

func collectPackages(ctx context.Context, store artifactStore, dest string, t target, b *build, signedSource string) error {
	e := evidence{configs: make(map[string][]byte), modules: make(map[string][]module)}
	unsigned := "linux-image-unsigned-" + t.Release
	for _, name := range keys(t.Packages) {
		spec := t.Packages[name]
		file, err := store.local(spec, name+".deb")
		if err != nil {
			return err
		}
		out, err := exec.CommandContext(ctx, "dpkg-deb", "-f", file).Output()
		if err != nil {
			return errors.Wrapf(err, "read metadata for %s", name)
		}
		h, err := control(out)
		if err != nil {
			return err
		}
		source := b.Source.Name
		if name == b.Image {
			source = signedSource
		}
		if h.Get("Package") != name || h.Get("Version") != t.Version ||
			h.Get("Architecture") != t.Architecture || !sourceField(h.Get("Source"), source, t.Version) {
			return errors.Errorf("unexpected package identity for %s", name)
		}
		b.Packages[name] = packageInfo{Version: t.Version, Architecture: t.Architecture, Source: source, Artifact: spec}
		if err := e.read(ctx, file, name, t.Release, name == unsigned); err != nil {
			return errors.Wrapf(err, "inspect %s", name)
		}
	}

	config := e.configs["boot/config-"+t.Release]
	if !e.image || len(config) == 0 || e.order == nil || e.builtin == nil {
		return errors.New("missing kernel image, config, modules.order, or modules.builtin")
	}
	for name, other := range e.configs {
		if !bytes.Equal(config, other) {
			return errors.Errorf("config %s differs from the shipped config", name)
		}
	}
	for p := range strings.FieldsSeq(string(e.order)) {
		if len(e.modules[modulePath(p)]) == 0 {
			return errors.Errorf("module listed in modules.order not found in supplied packages: %s", p)
		}
	}
	if err := os.MkdirAll(dest, 0755); err != nil {
		return errors.Wrap(err, "create build staging directory")
	}
	for name, data := range map[string][]byte{
		"config": config, "modules.order": e.order, "modules.builtin": e.builtin,
	} {
		if err := os.WriteFile(filepath.Join(dest, name), data, 0644); err != nil {
			return errors.Wrapf(err, "write %s", name)
		}
	}
	return errors.Wrap(util.Write(filepath.Join(dest, "modules.json"), e.modules), "write module index")
}

func (e *evidence) read(ctx context.Context, file, name, release string, unsigned bool) error {
	cmd := exec.CommandContext(ctx, "dpkg-deb", "--fsys-tarfile", file)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return errors.Wrap(err, "open data archive")
	}
	if err := cmd.Start(); err != nil {
		return errors.Wrap(err, "start dpkg-deb")
	}
	readErr := e.readTar(tar.NewReader(stdout), name, release, unsigned)
	// Drain the pipe before Wait even if the tar reader reached its end marker.
	_, drainErr := io.Copy(io.Discard, stdout)
	waitErr := cmd.Wait()
	if readErr != nil {
		return readErr
	}
	if drainErr != nil {
		return errors.Wrap(drainErr, "drain data archive")
	}
	return errors.Wrapf(waitErr, "read data archive: %s", stderr.String())
}

func (e *evidence) readTar(tr *tar.Reader, name, release string, unsigned bool) error {
	modulesPrefix := "lib/modules/" + release + "/"
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errors.Wrap(err, "read package member")
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		p := strings.TrimPrefix(path.Clean(h.Name), "/")
		if unsigned && p == "boot/vmlinuz-"+release && h.Size > 0 {
			e.image = true
		}
		rel := strings.TrimPrefix(p, "usr/")
		if part, ok := strings.CutPrefix(rel, modulesPrefix); ok && strings.HasSuffix(modulePath(part), ".ko") {
			k := modulePath(part)
			e.modules[k] = append(e.modules[k], module{Package: name, Path: p})
		}
		var data *[]byte
		switch {
		case rel == modulesPrefix+"modules.order":
			data = &e.order
		case rel == modulesPrefix+"modules.builtin":
			data = &e.builtin
		case p == "boot/config-"+release, p == "usr/src/linux-headers-"+release+"/.config", p == "usr/lib/linux/"+release+"/config":
			value, err := readEvidence(tr, h.Size)
			if err != nil {
				return err
			}
			if previous, ok := e.configs[p]; ok && !bytes.Equal(previous, value) {
				return errors.Errorf("conflicting copies of %s", p)
			}
			e.configs[p] = value
		}
		if data != nil {
			value, err := readEvidence(tr, h.Size)
			if err != nil {
				return err
			}
			if *data != nil && !bytes.Equal(*data, value) {
				return errors.Errorf("conflicting copies of %s", p)
			}
			*data = value
		}
	}
}

func readEvidence(r io.Reader, size int64) ([]byte, error) {
	if size < 0 || size > 16<<20 {
		return nil, errors.Errorf("unexpected evidence size %d", size)
	}
	data := make([]byte, size)
	_, err := io.ReadFull(r, data)
	return data, errors.Wrap(err, "read package evidence")
}

func writeTree(src, dest, version string) (string, error) {
	hash := sha256.New()
	// hash.Hash.Write never returns an error.
	_, _ = fmt.Fprintln(hash, version)
	files := []string{}
	err := filepath.WalkDir(src, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			return errors.Wrap(err, "walk distribution source")
		}
		if d.IsDir() {
			return nil
		}
		name, err := filepath.Rel(src, full)
		if err != nil {
			return errors.Wrap(err, "get source-relative filename")
		}
		name = filepath.ToSlash(name)
		if !d.Type().IsRegular() && d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		files = append(files, name)
		_, _ = fmt.Fprintf(hash, "file %q\n", name)
		if !d.Type().IsRegular() || !util.IsLinuxKbuild(name) {
			return nil
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return errors.Wrapf(err, "read %s", name)
		}
		_, _ = fmt.Fprintf(hash, "kbuild %x\n", sha256.Sum256(data))
		target := filepath.Join(dest, "origin", name)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return errors.Wrapf(err, "create directory for %s", name)
		}
		return errors.Wrapf(os.WriteFile(target, data, 0644), "write %s", name)
	})
	if err != nil {
		return "", err
	}
	if _, err := os.Stat(filepath.Join(dest, "origin", "Makefile")); err != nil {
		return "", errors.Wrap(err, "check top-level Makefile")
	}
	if err := util.Write(filepath.Join(dest, "files.json"), files); err != nil {
		return "", errors.Wrap(err, "write source paths")
	}
	if err := util.Write(filepath.Join(dest, "release.json"), map[string]string{"version": version}); err != nil {
		return "", errors.Wrap(err, "write source release")
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}
