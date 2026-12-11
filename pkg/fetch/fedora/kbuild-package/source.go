package kbuildpackage

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	"github.com/cavaliergopher/cpio"
	"github.com/pkg/errors"
)

func prepareSource(ctx context.Context, t target, blobs, work, dest string) error {
	p := t.Preparation
	remaining := map[string]bool{"kernel.spec": true, p.Tarball: true}
	for _, name := range slices.Concat(p.Patches, p.Copy) {
		remaining[name] = true
	}
	seen := map[string]bool{}
	err := inspectRPM(ctx, t, blobs, t.Source, "source", func(h *cpio.Header, r io.Reader) error {
		name := strings.TrimPrefix(h.Name, "./")
		if seen[name] {
			return errors.Errorf("duplicate SRPM input %s", name)
		}
		if !remaining[name] {
			return nil
		}
		f, err := os.Create(filepath.Join(work, name))
		if err != nil {
			return errors.Wrap(err, "stage SRPM member")
		}
		_, copyErr := io.Copy(f, r)
		closeErr := f.Close()
		if copyErr != nil {
			return errors.Wrap(copyErr, "copy SRPM member")
		}
		if closeErr != nil {
			return errors.Wrap(closeErr, "close SRPM member")
		}
		delete(remaining, name)
		seen[name] = true
		return nil
	})
	if err != nil {
		return err
	}
	if len(remaining) != 0 {
		return errors.Errorf("missing SRPM inputs %v", remaining)
	}
	spec, err := os.ReadFile(filepath.Join(work, "kernel.spec"))
	if err != nil {
		return errors.Wrap(err, "read kernel.spec")
	}
	if !strings.EqualFold(fmt.Sprintf("%x", sha256.Sum256(spec)), p.SpecSHA256) {
		return errors.New("kernel.spec differs from the spec pinned by sourcePreparation")
	}
	source := filepath.Join(work, "source")
	if err := os.Mkdir(source, 0755); err != nil {
		return errors.Wrap(err, "stage Linux source")
	}
	if err := run(ctx, source, "tar", "--extract", "--xz", "--file", filepath.Join(work, p.Tarball),
		"--strip-components=1", "--no-same-owner", "--no-same-permissions"); err != nil {
		return err
	}
	for _, name := range p.Copy {
		data, err := os.ReadFile(filepath.Join(work, name))
		if err != nil {
			return errors.Wrapf(err, "read SRPM build file %s", name)
		}
		f, err := os.OpenFile(filepath.Join(source, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return errors.Wrapf(err, "stage SRPM build file %s", name)
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil {
			return errors.Wrapf(writeErr, "write SRPM build file %s", name)
		}
		if closeErr != nil {
			return errors.Wrapf(closeErr, "close SRPM build file %s", name)
		}
	}
	if len(p.Patches) != 0 {
		if err := run(ctx, source, "git", "init", "--quiet"); err != nil {
			return err
		}
		for _, patch := range p.Patches {
			if err := run(ctx, source, "git", "apply", "--", filepath.Join(work, patch)); err != nil {
				return err
			}
		}
	}
	return writeTree(source, dest, t.Version+"-"+t.Release)
}

func run(ctx context.Context, dir, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GIT_") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	out, err := cmd.CombinedOutput()
	return errors.Wrapf(err, "%s %s: %s", name, strings.Join(args, " "), out)
}

func writeTree(source, dest, version string) error {
	var files []string
	err := filepath.WalkDir(source, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			return errors.Wrap(err, "walk Fedora source")
		}
		rel, err := filepath.Rel(source, full)
		if err != nil {
			return errors.Wrap(err, "get relative source path")
		}
		if rel == ".git" && d.IsDir() {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() && d.Type()&fs.ModeSymlink == 0 {
			return nil
		}
		name := filepath.ToSlash(rel)
		files = append(files, name)
		if !d.Type().IsRegular() || !util.IsLinuxKbuild(name) {
			return nil
		}
		data, err := os.ReadFile(full)
		if err != nil {
			return errors.Wrapf(err, "read %s", name)
		}
		to := filepath.Join(dest, "origin", rel)
		if err := os.MkdirAll(filepath.Dir(to), 0755); err != nil {
			return errors.Wrapf(err, "create Kbuild directory for %s", name)
		}
		return errors.Wrapf(os.WriteFile(to, data, 0644), "write %s", name)
	})
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dest, "origin", "Makefile")); err != nil {
		return errors.Wrap(err, "check source Makefile")
	}
	if err := util.Write(filepath.Join(dest, "files.json"), files); err != nil {
		return errors.Wrap(err, "write source paths")
	}
	return errors.Wrap(util.Write(filepath.Join(dest, "release.json"), map[string]string{"version": version}), "write source release")
}
