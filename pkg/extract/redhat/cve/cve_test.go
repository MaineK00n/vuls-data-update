package cve_test

import (
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/redhat/cve"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	vcTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	rangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	vcPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	vcSourcePackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/source"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
)

func TestExtract(t *testing.T) {
	tests := []struct {
		name     string
		args     string
		golden   string
		hasError bool
	}{
		{
			// CVE-2026-88893 also lists a package of an unexpected format,
			// which is skipped with a warning.
			name:   "happy",
			args:   filepath.Join("testdata", "fixtures", "happy"),
			golden: filepath.Join("testdata", "golden", "happy"),
		},
		{
			name:     "RHEL CPE with an unknown major errors",
			args:     filepath.Join("testdata", "fixtures", "rhel_cpe_unknown_major_error"),
			hasError: true,
		},
		{
			name:     "RHEL CPE with no version errors",
			args:     filepath.Join("testdata", "fixtures", "rhel_cpe_no_version_error"),
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			err := cve.Extract(tt.args, cve.WithDir(dir))
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred, test passed
				return
			default:
				if err := utiltest.Diff(tt.golden, dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

func TestRHELMajor(t *testing.T) {
	tests := []struct {
		name       string
		cpe        string
		want       string
		wantStream bool
		wantErr    bool
	}{
		{name: "enterprise_linux /o", cpe: "cpe:/o:redhat:enterprise_linux:9", want: "9"},
		{name: "enterprise_linux /a", cpe: "cpe:/a:redhat:enterprise_linux:8", want: "8"},
		{name: "enterprise_linux with minor", cpe: "cpe:/o:redhat:enterprise_linux:10.2", want: "10"},
		{name: "enterprise_linux 2.1", cpe: "cpe:/o:redhat:enterprise_linux:2.1", want: "2.1"},
		{name: "rhel_els", cpe: "cpe:/o:redhat:rhel_els:7", want: "7"},
		{name: "enterprise_linux_eus", cpe: "cpe:/o:redhat:enterprise_linux_eus:10.0", want: "10", wantStream: true},
		{name: "rhel_eus", cpe: "cpe:/a:redhat:rhel_eus:9.6", want: "9", wantStream: true},
		{name: "rhel_eus of RHEL 4", cpe: "cpe:/o:redhat:rhel_eus:4.7", want: "4", wantStream: true},
		{name: "rhel_eus_long_life", cpe: "cpe:/o:redhat:rhel_eus_long_life:8.4", want: "8", wantStream: true},
		{name: "rhel_aus", cpe: "cpe:/o:redhat:rhel_aus:8.2", want: "8", wantStream: true},
		{name: "rhel_e4s", cpe: "cpe:/a:redhat:rhel_e4s:9.2", want: "9", wantStream: true},
		{name: "rhel_tus", cpe: "cpe:/o:redhat:rhel_tus:6.6", want: "6", wantStream: true},
		{name: "rhel_mission_critical", cpe: "cpe:/o:redhat:rhel_mission_critical:6.2", want: "6", wantStream: true},
		{name: "variant", cpe: "cpe:/a:redhat:enterprise_linux:8::nfv", want: ""},
		{name: "variant of rhel_els", cpe: "cpe:/o:redhat:rhel_els:7::hypervisor", want: ""},
		{name: "variant of an update stream", cpe: "cpe:/a:redhat:rhel_eus:9.4::highavailability", want: ""},
		{name: "layered product", cpe: "cpe:/a:redhat:logging:5.8::el9", want: ""},
		{name: "add-on", cpe: "cpe:/a:redhat:rhel_software_collections:3::el7", want: ""},
		{name: "add-on without channel suffix", cpe: "cpe:/a:redhat:rhel_extras:6", want: ""},
		{name: "not redhat", cpe: "cpe:/o:fedoraproject:fedora:40", want: ""},
		{name: "unknown major", cpe: "cpe:/a:redhat:enterprise_linux:11", wantErr: true},
		{name: "no major", cpe: "cpe:/o:redhat:rhel_els:", wantErr: true},
		{name: "no version", cpe: "cpe:/o:redhat:enterprise_linux", wantErr: true},
		{name: "no version of an update stream", cpe: "cpe:/a:redhat:rhel_eus", wantErr: true},
		{name: "not RHEL with no version", cpe: "cpe:/a:redhat:jbosseapxp", want: ""},
		{name: "vendor only", cpe: "cpe:/o:redhat", want: ""},
		{name: "unknown major of an update stream", cpe: "cpe:/a:redhat:rhel_eus:11.0", wantErr: true},
		{name: "unknown major of a variant", cpe: "cpe:/a:redhat:enterprise_linux:11::nfv", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, gotStream, err := cve.RHELMajor(tt.cpe)
			if (err != nil) != tt.wantErr {
				t.Errorf("RHELMajor() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want || gotStream != tt.wantStream {
				t.Errorf("RHELMajor() = (%q, %t), want (%q, %t)", got, gotStream, tt.want, tt.wantStream)
			}
		})
	}
}

func TestBuildCriterion(t *testing.T) {
	unconverted := func(name, published, description string) *criterionTypes.Criterion {
		return &criterionTypes.Criterion{
			Type: criterionTypes.CriterionTypeVersion,
			Version: &vcTypes.Criterion{
				Vulnerable: true,
				FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
				Package: vcPackageTypes.Package{
					Type:   vcPackageTypes.PackageTypeSource,
					Source: &vcSourcePackageTypes.Package{Name: name},
				},
				Affected: &affectedTypes.Affected{
					Type:      rangeTypes.RangeTypeUnconverted,
					Published: &affectedTypes.Published{Fixed: published, Description: description},
				},
			},
		}
	}

	tests := []struct {
		name    string
		pkg     string
		stream  string
		want    *criterionTypes.Criterion
		wantErr bool
	}{
		{name: "nevr", pkg: "curl-0:8.6.0-3.el9", want: unconverted("curl", "0:8.6.0-3.el9", "source package without binary package list")},
		{name: "rpm of a module", pkg: "bind-dyndb-ldap-32:11.6-4.module+el8.3.0+6872+cbd4f0dc", want: unconverted("bind-dyndb-ldap", "32:11.6-4.module+el8.3.0+6872+cbd4f0dc", "module package without module info")},
		{name: "nevr with a non-zero epoch", pkg: "perl-4:5.16.3-299.el7_9", want: unconverted("perl", "4:5.16.3-299.el7_9", "source package without binary package list")},
		{name: "nevr with a dotted name", pkg: "python3.12-0:3.12.5-2.el8_10", want: unconverted("python3.12", "0:3.12.5-2.el8_10", "source package without binary package list")},
		{name: "module build with a hex context", pkg: "php:7.4-8080020230118140634.cc342424", want: unconverted("php:7.4", "php:7.4-8080020230118140634.cc342424", "module build without package list")},
		{name: "module build with a rhel9 context", pkg: "nodejs:18-9020020230531092345.rhel9", want: unconverted("nodejs:18", "nodejs:18-9020020230531092345.rhel9", "module build without package list")},
		{name: "module build with a numeric context", pkg: "redis:7-9050020250115104757.9", want: unconverted("redis:7", "redis:7-9050020250115104757.9", "module build without package list")},
		{name: "module build with a hyphenated stream", pkg: "virt:rhel-8000020190510171727.55190bc5", want: unconverted("virt:rhel", "virt:rhel-8000020190510171727.55190bc5", "module build without package list")},
		{name: "container image", pkg: "rhel9/toolbox:9.4-12.1725906880"},
		{name: "container image with an rpm-like tag", pkg: "rhel10/podman:7:5.8.2-9.el10_2"},
		{name: "container image like a module build", pkg: "rhel9/flatpak-sdk:el9-9040020240312160503.1730252513"},
		{name: "kpatch-patch", pkg: "kpatch-patch"},
		{name: "nevr without epoch", pkg: "ruby3-3-main-3.3.10-23.1.hum1", wantErr: true},
		{name: "bare name", pkg: "wildfly-undertow", wantErr: true},
		{name: "nevr of an update stream", pkg: "postgresql-0:13.13-1.el9_0", stream: "cpe:/a:redhat:rhel_eus:9.0", want: unconverted("postgresql", "0:13.13-1.el9_0", "update stream cpe:/a:redhat:rhel_eus:9.0")},
		{name: "module build of an update stream", pkg: "redis:6-8040020250123095605.522a0ee4", stream: "cpe:/a:redhat:rhel_aus:8.4", want: unconverted("redis:6", "redis:6-8040020250123095605.522a0ee4", "module build without package list")},
		{name: "rpm of a module of an update stream", pkg: "bind-dyndb-ldap-32:11.6-4.module+el8.3.0+6872+cbd4f0dc", stream: "cpe:/a:redhat:rhel_eus:8.6", want: unconverted("bind-dyndb-ldap", "32:11.6-4.module+el8.3.0+6872+cbd4f0dc", "module package without module info")},
		{name: "container image of an update stream", pkg: "rhel9/toolbox:9.4-12.1725906880", stream: "cpe:/a:redhat:rhel_eus:9.4"},
		{name: "kpatch-patch of an update stream", pkg: "kpatch-patch", stream: "cpe:/o:redhat:rhel_eus:8.6"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cve.BuildCriterion(tt.pkg, tt.stream)
			if (err != nil) != tt.wantErr {
				t.Errorf("BuildCriterion() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("BuildCriterion(). (-expected +got):\n%s", diff)
			}
		})
	}
}

// Every criterion is unconverted and takes no part in detection, so none may
// accept a version, not even one below the fix it records.
func TestBuildCriterion_unconvertedAcceptsNothing(t *testing.T) {
	for _, tt := range []struct {
		pkg    string
		stream string
		query  vcTypes.QuerySource
	}{
		{
			pkg:   "curl-0:8.6.0-3.el9",
			query: vcTypes.QuerySource{Family: ecosystemTypes.EcosystemTypeRedHat, Name: "curl", Version: "0:8.6.0-1.el9"},
		},
		{
			// A host's perl SRPM version takes the epoch of a binary RPM, e.g.
			// 1 of perl-Pod-Escapes, which a fixed criterion would compare as
			// below 4:5.16.3-299.el7_9 however new the host's perl is.
			pkg:   "perl-4:5.16.3-299.el7_9",
			query: vcTypes.QuerySource{Family: ecosystemTypes.EcosystemTypeRedHat, Name: "perl", Version: "1:5.16.3-299.el7_9"},
		},
		{
			pkg:    "postgresql-0:13.13-1.el9_0",
			stream: "cpe:/a:redhat:rhel_eus:9.0",
			query:  vcTypes.QuerySource{Family: ecosystemTypes.EcosystemTypeRedHat, Name: "postgresql", Version: "0:13.11-1.el9_2"},
		},
		{
			pkg:   "redis:7-9050020250115104757.9",
			query: vcTypes.QuerySource{Family: ecosystemTypes.EcosystemTypeRedHat, Name: "redis:7", Version: "0:0-0"},
		},
	} {
		t.Run(tt.pkg, func(t *testing.T) {
			c, err := cve.BuildCriterion(tt.pkg, tt.stream)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := c.Accept(criterionTypes.Query{Version: []vcTypes.Query{{Source: &tt.query}}}, nil)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			if len(got.Accepts.Version) > 0 || len(got.Warnings) > 0 {
				t.Errorf("Accept() = %+v, want no accepted query and no warning", got)
			}
		})
	}
}
