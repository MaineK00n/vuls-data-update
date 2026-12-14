package errata_test

import (
	"encoding/json/v2"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/internal/rhelminor"
	"github.com/MaineK00n/vuls-data-update/pkg/extract/rocky/errata"
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
	fetchTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/rocky/errata"
)

func TestSIGProduct(t *testing.T) {
	tests := []struct {
		name    string
		args    string
		want    bool
		wantErr bool
	}{
		{name: "SIG Cloud", args: "Rocky Linux 9 SIG Cloud x86_64", want: true},
		{name: "SIG Cloud of 8", args: "Rocky Linux 8 SIG Cloud aarch64", want: true},
		{name: "another SIG", args: "Rocky Linux 9 SIG Kernel x86_64", want: true},
		{name: "distribution", args: "Rocky Linux 9 x86_64", want: false},
		{name: "minor", args: "Rocky Linux 9.6 aarch64", want: false},
		{name: "legacy", args: "Rocky Linux 9.0 x86_64 (Legacy)", want: false},
		{name: "another product", args: "Rocky Linux 9 Cloud x86_64", wantErr: true},
		{name: "another qualifier", args: "Rocky Linux 9 x86_64 (Cloud)", wantErr: true},
		{name: "more after the qualifier", args: "Rocky Linux 9.0 x86_64 (Legacy) Cloud", wantErr: true},
		{name: "no arch", args: "Rocky Linux 9", wantErr: true},
		{name: "empty", args: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := errata.SIGProduct(tt.args)
			if (err != nil) != tt.wantErr {
				t.Fatalf("SIGProduct() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("SIGProduct() = %t, want %t", got, tt.want)
			}
		})
	}
}

func TestMinorAdvisories(t *testing.T) {
	cves := []vulnerabilityContentTypes.VulnerabilityID{"CVE-2026-0001"}
	tests := []struct {
		name    string
		args    string // the advisory, as the raw errata have it
		want    []rhelminor.Advisory
		wantErr bool
	}{
		{
			name: "binaries of the kernel source package, and of another",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.src.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "bpftool-0:7.6.0-687.59.1.el9_8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "linux-firmware-0:20260801-149.el9_8.src.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "linux-firmware-0:20260801-149.el9_8.noarch.rpm", "product_name": "Rocky Linux 9 x86_64"}
			]}`,
			want: []rhelminor.Advisory{{
				ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:9", Raws: []string{"raw"}, CVEs: cves,
				Builds: []rhelminor.Build{
					{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "687.59.1.el9_8", Kernel: true},
					{Name: "bpftool", Arch: "x86_64", Epoch: "0", Version: "7.6.0", Release: "687.59.1.el9_8", Kernel: true},
					{Name: "linux-firmware", Arch: "noarch", Epoch: "0", Version: "20260801", Release: "149.el9_8"},
				},
			}},
		},
		{
			name: "packages of no kernel",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "curl-0:7.76.1-40.el9_8.8.src.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "curl-0:7.76.1-40.el9_8.8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "libcurl-0:7.76.1-40.el9_8.8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"}
			]}`,
			want: []rhelminor.Advisory{{
				ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:9", Raws: []string{"raw"}, CVEs: cves,
				Builds: []rhelminor.Build{
					{Name: "curl", Arch: "x86_64", Epoch: "0", Version: "7.76.1", Release: "40.el9_8.8"},
					{Name: "libcurl", Arch: "x86_64", Epoch: "0", Version: "7.76.1", Release: "40.el9_8.8"},
				},
			}},
		},
		{
			name: "binary of another release than the source package",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-70.30.1.el9.src.rpm", "product_name": "Rocky Linux 9.0 x86_64 (Legacy)"},
				{"nevra": "kernel-0:5.14.0-70.30.1.el9.src.rpm", "product_name": "Rocky Linux 9.0 aarch64 (Legacy)"},
				{"nevra": "kernel-0:5.14.0-70.30.1.el9.aarch64.rpm", "product_name": "Rocky Linux 9.0 aarch64 (Legacy)"},
				{"nevra": "kernel-0:5.14.0-70.30.1.el9_0.x86_64.rpm", "product_name": "Rocky Linux 9.0 x86_64 (Legacy)"}
			]}`,
			want: []rhelminor.Advisory{{
				ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:9", Raws: []string{"raw"}, CVEs: cves,
				Builds: []rhelminor.Build{
					{Name: "kernel", Arch: "aarch64", Epoch: "0", Version: "5.14.0", Release: "70.30.1.el9", Kernel: true},
					{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "70.30.1.el9_0"},
				},
			}},
		},
		{
			name: "modular source package",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.src.rpm", "module_name": "kernel", "module_stream": "rhel9", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"}
			]}`,
			want: []rhelminor.Advisory{{
				ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:9", Raws: []string{"raw"}, CVEs: cves,
				Builds: []rhelminor.Build{
					{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "687.59.1.el9_8"},
				},
			}},
		},
		{
			name: "modular binary package",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.src.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kmod-example-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "module_name": "kmod-example", "module_stream": "rhel9", "product_name": "Rocky Linux 9 x86_64"}
			]}`,
			want: []rhelminor.Advisory{{
				ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:9", Raws: []string{"raw"}, CVEs: cves,
				Builds: []rhelminor.Build{
					{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "687.59.1.el9_8", Kernel: true},
				},
			}},
		},
		{
			name: "module package without module info",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "nodejs-1:20.19.5-1.module+el9.7.0+40345+2bf6a5a1.src.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "nodejs-1:20.19.5-1.module+el9.7.0+40345+2bf6a5a1.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"}
			]}`,
		},
		{
			name: "source package with a module name only",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.src.rpm", "module_name": "kernel", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"}
			]}`,
			want: []rhelminor.Advisory{{
				ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:9", Raws: []string{"raw"}, CVEs: cves,
				Builds: []rhelminor.Build{
					{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "687.59.1.el9_8"},
				},
			}},
		},
		{
			name: "source package with a module stream only",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.src.rpm", "module_stream": "rhel9", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"}
			]}`,
			want: []rhelminor.Advisory{{
				ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:9", Raws: []string{"raw"}, CVEs: cves,
				Builds: []rhelminor.Build{
					{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "687.59.1.el9_8"},
				},
			}},
		},
		{
			name: "binary packages with a module name or stream only",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.src.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kmod-a-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "module_name": "kmod-a", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kmod-b-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "module_stream": "rhel9", "product_name": "Rocky Linux 9 x86_64"}
			]}`,
			want: []rhelminor.Advisory{{
				ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:9", Raws: []string{"raw"}, CVEs: cves,
				Builds: []rhelminor.Build{
					{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "687.59.1.el9_8", Kernel: true},
				},
			}},
		},
		{
			name: "two majors, in the order of the majors",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.src.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kernel-0:4.18.0-553.5.1.el8_10.src.rpm", "product_name": "Rocky Linux 8 x86_64"},
				{"nevra": "kernel-0:4.18.0-553.5.1.el8_10.x86_64.rpm", "product_name": "Rocky Linux 8 x86_64"}
			]}`,
			want: []rhelminor.Advisory{
				{
					ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:8", Raws: []string{"raw"}, CVEs: cves,
					Builds: []rhelminor.Build{
						{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "4.18.0", Release: "553.5.1.el8_10", Kernel: true},
					},
				},
				{
					ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:9", Raws: []string{"raw"}, CVEs: cves,
					Builds: []rhelminor.Build{
						{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "687.59.1.el9_8", Kernel: true},
					},
				},
			},
		},
		{
			name: "SIG Cloud build left out",
			args: `{"name": "RXSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-687.61.1.el9_8.cloud.1.0.src.rpm", "product_name": "Rocky Linux 9 SIG Cloud x86_64"},
				{"nevra": "kernel-0:5.14.0-687.61.1.el9_8.cloud.1.0.x86_64.rpm", "product_name": "Rocky Linux 9 SIG Cloud x86_64"}
			]}`,
		},
		{
			name: "SIG build left out by its own product, beside a distribution build",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.src.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.aarch64.rpm", "product_name": "Rocky Linux 9 aarch64"},
				{"nevra": "kernel-0:5.14.0-687.59.1.el9_8.x86_64.rpm", "product_name": "Rocky Linux 9 SIG Cloud x86_64"}
			]}`,
			want: []rhelminor.Advisory{{
				ID: "RLSA-2026:1", Path: "path", Ecosystem: "rocky:9", Raws: []string{"raw"}, CVEs: cves,
				Builds: []rhelminor.Build{
					{Name: "kernel", Arch: "aarch64", Epoch: "0", Version: "5.14.0", Release: "687.59.1.el9_8", Kernel: true},
				},
			}},
		},
		{
			name: "product neither the distribution's nor a SIG's",
			args: `{"name": "RXSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:5.14.0-687.61.1.el9_8.cloud.1.0.src.rpm", "product_name": "Rocky Linux 9 Cloud x86_64"},
				{"nevra": "kernel-0:5.14.0-687.61.1.el9_8.cloud.1.0.x86_64.rpm", "product_name": "Rocky Linux 9 Cloud x86_64"}
			]}`,
			wantErr: true,
		},
		{
			name: "no source package",
			args: `{"name": "RXSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "kernel-0:4.18.0-553.8.1.el8_10.cloud.0.1.x86_64.rpm", "product_name": "Rocky Linux 8 SIG Cloud x86_64"}
			]}`,
		},
		{
			name: "no epoch",
			args: `{"name": "RLSA-2026:1", "cves": [{"cve": "CVE-2026-0001"}], "packages": [
				{"nevra": "curl-7.76.1-40.el9_8.8.src.rpm", "product_name": "Rocky Linux 9 x86_64"},
				{"nevra": "curl-7.76.1-40.el9_8.8.x86_64.rpm", "product_name": "Rocky Linux 9 x86_64"}
			]}`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var a fetchTypes.Advisory
			if err := json.Unmarshal([]byte(tt.args), &a); err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := errata.MinorAdvisories("path", a, []string{"raw"})
			if (err != nil) != tt.wantErr {
				t.Fatalf("MinorAdvisories() error = %v, wantErr %v", err, tt.wantErr)
			}
			if diff := cmp.Diff(tt.want, got, cmpopts.IgnoreUnexported(rhelminor.Build{}), cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("(-expected +got):\n%s", diff)
			}
		})
	}
}

// TestExtractComparableRanges checks that vuls can compare every range
// endpoint written for the advisories with holes with its criterion's fixed
// version. Affected.Accept skips a range whose endpoint the rpm comparison
// for rocky refuses, e.g. a version with ".cloud" against one without: a SIG
// Cloud kernel's criterion with holes made of the distribution's versions
// would match no SIG Cloud kernel at all.
func TestExtractComparableRanges(t *testing.T) {
	for _, name := range []string{"kernel", "zstream"} {
		t.Run(name, func(t *testing.T) {
			fixturePath, err := utiltest.QueryUnescapeFileTree(t.TempDir(), filepath.Join("testdata", "fixtures", name))
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			dir := t.TempDir()
			if err := errata.Extract(fixturePath, errata.WithDir(dir)); err != nil {
				t.Fatal("unexpected error:", err)
			}

			if err := filepath.WalkDir(filepath.Join(dir, "data"), func(path string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				bs, err := os.ReadFile(path)
				if err != nil {
					return errors.Wrapf(err, "read %s", path)
				}
				var data dataTypes.Data
				if err := json.Unmarshal(bs, &data); err != nil {
					return errors.Wrapf(err, "unmarshal %s", path)
				}
				for _, det := range data.Detections {
					for _, c := range det.Conditions {
						if err := checkComparable(c.Criteria); err != nil {
							t.Errorf("%s, %s: %v", filepath.Base(path), c.Tag, err)
						}
					}
				}
				return nil
			}); err != nil {
				t.Fatal("unexpected error:", err)
			}
		})
	}
}

// checkComparable returns an error for the first range endpoint in ca that
// the rpm comparison for rocky cannot compare with its criterion's fixed
// version.
func checkComparable(ca criteriaTypes.Criteria) error {
	for _, c := range ca.Criterias {
		if err := checkComparable(c); err != nil {
			return err
		}
	}
	for _, c := range ca.Criterions {
		if c.Version == nil || c.Version.Affected == nil {
			continue
		}
		a := c.Version.Affected
		for _, r := range a.Range {
			for _, e := range []string{r.Equal, r.GreaterEqual, r.GreaterThan, r.LessEqual, r.LessThan} {
				if e == "" {
					continue
				}
				for _, f := range a.Fixed {
					if _, err := a.Type.CompareVersions(ecosystemTypes.EcosystemTypeRocky, e, f); err != nil {
						return errors.Wrapf(err, "compare %s with %s", e, f)
					}
				}
			}
		}
	}
	return nil
}
