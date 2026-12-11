package kbuildpackage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
	"github.com/pkg/errors"
)

type artifactStore struct {
	dir    string
	stage  string
	client *utilhttp.Client
}

var errArchivedChecksum = errors.New("SHA-256 mismatch for archived artifact")

func (s artifactStore) acquire(ctx context.Context, t target) error {
	if err := os.MkdirAll(s.dir, 0755); err != nil {
		return errors.Wrap(err, "create origin blob directory")
	}
	dsc, err := s.download(ctx, t.Source, "source.dsc")
	if err != nil {
		return err
	}
	if _, err := s.download(ctx, t.SignedSource, "signed.dsc"); err != nil {
		return err
	}
	h, err := getControl(dsc)
	if err != nil {
		return err
	}
	files, err := sourceInputs(h.Get("Checksums-Sha256"), t)
	if err != nil {
		return err
	}
	for _, name := range keys(files) {
		if _, err := s.download(ctx, files[name], name); err != nil {
			return err
		}
	}
	for _, name := range keys(t.Packages) {
		if _, err := s.download(ctx, t.Packages[name], name+".deb"); err != nil {
			return err
		}
	}
	return nil
}

func (s artifactStore) local(a artifact, name string) (string, error) {
	want := strings.ToLower(a.SHA256)
	if sum, err := hex.DecodeString(want); err != nil || len(sum) != sha256.Size {
		return "", errors.Errorf("invalid SHA-256 for %s", name)
	}
	dest := filepath.Join(s.dir, want)
	f, err := os.Open(dest)
	if err != nil {
		return "", errors.Wrapf(err, "open archived %s (%s)", name, want)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", errors.Wrapf(err, "read archived %s", name)
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return "", errors.Wrapf(errArchivedChecksum, "%s (%s)", name, want)
	}
	return dest, nil
}

func (s artifactStore) download(ctx context.Context, a artifact, name string) (string, error) {
	cached, cacheErr := s.local(a, name)
	if cacheErr == nil {
		return cached, nil
	}
	repair := errors.Is(cacheErr, errArchivedChecksum)
	if !repair && !errors.Is(cacheErr, os.ErrNotExist) {
		return "", cacheErr
	}
	u, err := url.Parse(a.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return "", errors.Errorf("invalid artifact URL for %s", name)
	}
	req, err := utilhttp.NewRequest(http.MethodGet, a.URL, utilhttp.WithRequestHeader(http.Header{"Accept-Encoding": {"identity"}}))
	if err != nil {
		return "", errors.Wrapf(err, "request %s", name)
	}
	resp, err := s.client.Do(req.WithContext(ctx))
	if err != nil {
		return "", errors.Wrapf(err, "download %s", name)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", errors.Errorf("download %s: HTTP %d", name, resp.StatusCode)
	}
	out, err := os.CreateTemp(s.stage, ".download-")
	if err != nil {
		return "", errors.Wrapf(err, "stage %s", name)
	}
	defer func() {
		// The temporary name is never used to read archived data.
		_ = os.Remove(out.Name())
	}()
	h := sha256.New()
	_, copyErr := io.Copy(io.MultiWriter(out, h), resp.Body)
	closeErr := out.Close()
	if copyErr != nil {
		return "", errors.Wrapf(copyErr, "download %s", name)
	}
	if closeErr != nil {
		return "", errors.Wrapf(closeErr, "close %s", name)
	}
	want := strings.ToLower(a.SHA256)
	if hex.EncodeToString(h.Sum(nil)) != want {
		return "", errors.Errorf("SHA-256 mismatch for %s", name)
	}
	dest := filepath.Join(s.dir, want)
	if repair {
		// Keep the old blob until a replacement has passed SHA-256 validation.
		if err := os.Rename(out.Name(), dest); err != nil {
			return "", errors.Wrapf(err, "replace archived %s (%s)", name, want)
		}
		return dest, nil
	}
	if err := os.Link(out.Name(), dest); err != nil {
		if os.IsExist(err) {
			return s.local(a, name)
		}
		return "", errors.Wrapf(err, "archive %s", name)
	}
	return dest, nil
}

func saveManifest(dest, stage string, t target) (bool, error) {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return false, errors.Wrap(err, "create origin manifest directory")
	}
	file := filepath.Join(stage, filepath.Base(dest))
	if err := util.Write(file, t); err != nil {
		return false, errors.Wrap(err, "write origin manifest")
	}
	// Keep the acquisition record of the first validated build.
	if err := os.Link(file, dest); err != nil {
		if os.IsExist(err) {
			return false, nil
		}
		return false, errors.Wrap(err, "archive origin manifest")
	}
	return true, nil
}
