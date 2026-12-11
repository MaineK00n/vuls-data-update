package kbuildpackage

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
)

func TestFetchRejectsIncompatibleIndexBeforeCollection(t *testing.T) {
	dir := t.TempDir()
	index := []byte(`{"schema":99,"distribution":"ubuntu"}`)
	if err := os.WriteFile(filepath.Join(dir, "index.json"), index, 0644); err != nil {
		t.Fatal(err)
	}
	manifest := filepath.Join(t.TempDir(), "manifest.json")
	target := target{
		Suite: "jammy", OSVersion: "22.04", Release: "5.15.0-135-generic",
		Architecture: "amd64", Version: "5.15.0-135.146",
		Packages: map[string]artifact{
			"linux-image-5.15.0-135-generic":          {},
			"linux-image-unsigned-5.15.0-135-generic": {},
			"linux-modules-5.15.0-135-generic":        {},
		},
	}
	if err := util.Write(manifest, target); err != nil {
		t.Fatal(err)
	}
	if err := Fetch(context.Background(), manifest, WithDir(dir)); err == nil || !strings.Contains(err.Error(), "incompatible dataset index") {
		t.Fatalf("expected index rejection before collection, got %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "index.json" {
		t.Fatalf("unexpected output entries: %v", entries)
	}
	got, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, index) {
		t.Fatalf("index changed: %s", got)
	}
}

func TestPackageEvidenceGolden(t *testing.T) {
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	for _, entry := range []struct{ name, data string }{
		{"./boot/config-5.15.0-test", "CONFIG_CIFS=m\n"},
		{"./lib/modules/5.15.0-test/modules.order", "kernel/fs/cifs/cifs.ko\n"},
		{"./lib/modules/5.15.0-test/modules.builtin", ""},
		{"./lib/modules/5.15.0-test/kernel/fs/cifs/cifs.ko.zst", "module"},
		{"./lib/modules/5.15.0-test/ubuntu/iwlwifi/iwlwifi.ko", "module"},
		{"./boot/vmlinuz-5.15.0-test", "kernel"},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: 0644, Size: int64(len(entry.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(entry.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	e := evidence{configs: map[string][]byte{}, modules: map[string][]module{}}
	if err := e.readTar(tar.NewReader(&archive), "linux-image-unsigned-5.15.0-test", "5.15.0-test", true); err != nil {
		t.Fatal(err)
	}
	if !e.image || e.builtin == nil || len(e.builtin) != 0 || string(e.configs["boot/config-5.15.0-test"]) != "CONFIG_CIFS=m\n" {
		t.Fatalf("unexpected extracted evidence: %+v", e)
	}
	got := filepath.Join(t.TempDir(), "modules.json")
	if err := util.Write(got, e.modules); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("testdata/golden/modules.json")
	if err != nil {
		t.Fatal(err)
	}
	gotData, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(gotData), bytes.TrimSpace(want)) {
		t.Fatalf("unexpected module index:\n%s", gotData)
	}
}

func TestArchivedSourceManifest(t *testing.T) {
	bs := []byte(`{"suite":"xenial","osVersion":"16.04","release":"4.4.0-210-generic","architecture":"amd64","version":"4.4.0-210.242","sourceFiles":{"linux_4.4.0.orig.tar.gz":"https://old-releases.ubuntu.com/ubuntu/pool/main/l/linux/linux_4.4.0.orig.tar.gz"},"packages":{"linux-image-4.4.0-210-generic":{},"linux-image-unsigned-4.4.0-210-generic":{},"linux-modules-4.4.0-210-generic":{}}}`)
	var t0 target
	if err := json.Unmarshal(bs, &t0); err != nil {
		t.Fatal(err)
	}
	if err := t0.validate(); err != nil {
		t.Fatal(err)
	}
	t0.Packages["../other"] = artifact{}
	if err := t0.validate(); err == nil {
		t.Fatal("unexpected acceptance of malformed package name")
	}
}
