package kbuildpackage

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

func TestFetchRejectsIncompatibleIndexBeforeCollection(t *testing.T) {
	dir := t.TempDir()
	raw := filepath.Join(dir, "raw")
	if err := os.Mkdir(raw, 0755); err != nil {
		t.Fatal(err)
	}
	index := []byte(`{"schema":99,"distribution":"ubuntu"}`)
	if err := os.WriteFile(filepath.Join(raw, "index.json"), index, 0644); err != nil {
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
	if err := Fetch(t.Context(), manifest, WithDir(dir)); err == nil || !strings.Contains(err.Error(), "incompatible dataset index") {
		t.Fatalf("expected index rejection before collection, got %v", err)
	}
	entries, err := os.ReadDir(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "index.json" {
		t.Fatalf("unexpected output entries: %v", entries)
	}
	got, err := os.ReadFile(filepath.Join(raw, "index.json"))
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

func TestOfflineRejectsInvalidOrigin(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content []byte
		want    string
	}{
		{name: "missing", want: "open archived signed.dsc"},
		{name: "corrupt", content: []byte("corrupt descriptor"), want: "SHA-256 mismatch for archived artifact"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			origin := filepath.Join(dir, "origin")
			const release = "5.15.0-135-generic"
			spec := artifact{URL: "https://example.invalid/input", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("descriptor")))}
			target := target{
				Suite: "jammy", OSVersion: "22.04", Release: release,
				Architecture: "amd64", Version: "5.15.0-135.146",
				SignedSource: spec, Source: spec,
				Packages: map[string]artifact{
					"linux-image-" + release:          spec,
					"linux-image-unsigned-" + release: spec,
					"linux-modules-" + release:        spec,
				},
			}
			id, err := target.id()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := saveManifest(filepath.Join(origin, "manifests", id+".json"), t.TempDir(), target); err != nil {
				t.Fatal(err)
			}
			if tc.content != nil {
				blobs := filepath.Join(origin, "blobs")
				if err := os.MkdirAll(blobs, 0755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(blobs, spec.SHA256), tc.content, 0644); err != nil {
					t.Fatal(err)
				}
			}
			if err := Fetch(t.Context(), "", WithDir(dir), WithOffline()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected %q, got %v", tc.want, err)
			}
			if _, err := os.Stat(filepath.Join(dir, "raw")); !os.IsNotExist(err) {
				t.Fatalf("failed rebuild published raw data: %v", err)
			}
		})
	}
}

func TestTargetIDIgnoresMirrorURLs(t *testing.T) {
	spec := artifact{URL: "https://archive.example/source", SHA256: "0123abcd"}
	target := target{
		Source: spec, SignedSource: spec, Packages: map[string]artifact{"linux-image": spec},
	}
	first, err := target.id()
	if err != nil {
		t.Fatal(err)
	}
	spec.URL = "https://old-releases.example/source"
	target.Source, target.SignedSource = spec, spec
	target.Packages["linux-image"] = spec
	target.SourceFiles = map[string]string{"source.tar.gz": spec.URL}
	mirror, err := target.id()
	if err != nil {
		t.Fatal(err)
	}
	if mirror != first {
		t.Fatalf("mirror changed the build ID: %s vs %s", mirror, first)
	}
	spec.SHA256 = "0123abce"
	target.Packages["linux-image"] = spec
	changed, err := target.id()
	if err != nil {
		t.Fatal(err)
	}
	if changed == first {
		t.Fatal("different package content has the same build ID")
	}
}

func TestPublishChecksExistingOutput(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing map[string]string
		wantErr  bool
	}{
		{name: "identical", existing: map[string]string{"build.json": "build", "modules.json": "modules"}},
		{name: "missing module inventory", existing: map[string]string{"build.json": "build"}, wantErr: true},
		{name: "changed module inventory", existing: map[string]string{"build.json": "build", "modules.json": "changed"}, wantErr: true},
		{name: "extra file", existing: map[string]string{"build.json": "build", "modules.json": "modules", "extra": "extra"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			from, to := t.TempDir(), t.TempDir()
			for dir, files := range map[string]map[string]string{
				from: {"build.json": "build", "modules.json": "modules"},
				to:   tc.existing,
			} {
				for name, content := range files {
					if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
						t.Fatal(err)
					}
				}
			}
			err := publish(from, to)
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "differs from generated output") {
					t.Fatalf("expected a mismatch, got %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDownloadRepairsCorruptBlobOnlyWithVerifiedBytes(t *testing.T) {
	const original = "original artifact"
	const corrupt = "locally corrupted"
	for _, tc := range []struct {
		name, response, want string
		wantErr              bool
	}{
		{name: "verified response", response: original, want: original},
		{name: "wrong upstream response", response: "unexpected bytes", want: corrupt, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.response))
			}))
			defer server.Close()
			spec := artifact{URL: server.URL, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(original)))}
			store := artifactStore{dir: t.TempDir(), stage: t.TempDir(), client: utilhttp.NewClient(utilhttp.WithClientHTTPClient(server.Client()))}
			blob := filepath.Join(store.dir, spec.SHA256)
			if err := os.WriteFile(blob, []byte(corrupt), 0644); err != nil {
				t.Fatal(err)
			}

			got, err := store.download(t.Context(), spec, "package.deb")
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
					t.Fatalf("expected upstream checksum rejection, got %v", err)
				}
			} else if err != nil || got != blob {
				t.Fatalf("got (%q, %v), want (%q, nil)", got, err, blob)
			}

			data, err := os.ReadFile(blob)
			if err != nil {
				t.Fatal(err)
			}
			if string(data) != tc.want {
				t.Fatalf("archived bytes: got %q, want %q", data, tc.want)
			}
		})
	}
}
