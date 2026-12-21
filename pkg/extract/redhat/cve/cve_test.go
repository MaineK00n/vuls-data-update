package cve_test

import (
	"errors"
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
			// CVE-2026-88893 also lists a package of an unexpected format and
			// an entry of an unknown RHEL CPE variant (::nosuchvariant), which
			// are skipped with a warning, and one of ::appstream, which is
			// recorded. CVE-2019-25162 lists the EUS 9.4 kernel fix only under
			// the variants ::crb, ::nfv and ::realtime, which give one
			// criterion; CVE-2023-30441 only under ::supplementary, which is
			// left out.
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
		name    string
		cpe     string
		want    string
		wantErr error
	}{
		{name: "enterprise_linux /o", cpe: "cpe:/o:redhat:enterprise_linux:9", want: "9"},
		{name: "enterprise_linux /a", cpe: "cpe:/a:redhat:enterprise_linux:8", want: "8"},
		{name: "enterprise_linux with minor", cpe: "cpe:/o:redhat:enterprise_linux:10.2", want: "10"},
		{name: "enterprise_linux 2.1", cpe: "cpe:/o:redhat:enterprise_linux:2.1", want: "2.1"},
		{name: "rhel_els", cpe: "cpe:/o:redhat:rhel_els:7", want: "7"},
		{name: "enterprise_linux_eus", cpe: "cpe:/o:redhat:enterprise_linux_eus:10.0", want: "10"},
		{name: "rhel_eus", cpe: "cpe:/a:redhat:rhel_eus:9.6", want: "9"},
		{name: "rhel_eus of RHEL 4", cpe: "cpe:/o:redhat:rhel_eus:4.7", want: "4"},
		{name: "rhel_eus_long_life", cpe: "cpe:/o:redhat:rhel_eus_long_life:8.4", want: "8"},
		{name: "rhel_aus", cpe: "cpe:/o:redhat:rhel_aus:8.2", want: "8"},
		{name: "rhel_e4s", cpe: "cpe:/a:redhat:rhel_e4s:9.2", want: "9"},
		{name: "rhel_tus", cpe: "cpe:/o:redhat:rhel_tus:6.6", want: "6"},
		{name: "rhel_mission_critical", cpe: "cpe:/o:redhat:rhel_mission_critical:6.2", want: "6"},
		{name: "baseos", cpe: "cpe:/o:redhat:enterprise_linux:9::baseos", want: "9"},
		{name: "appstream", cpe: "cpe:/a:redhat:enterprise_linux:9::appstream", want: "9"},
		{name: "appstream of an update stream", cpe: "cpe:/a:redhat:rhel_eus:9.2::appstream", want: "9"},
		{name: "server", cpe: "cpe:/o:redhat:enterprise_linux:7::server", want: "7"},
		{name: "server of an update stream", cpe: "cpe:/o:redhat:rhel_eus:7.6::server", want: "7"},
		{name: "client", cpe: "cpe:/o:redhat:enterprise_linux:6::client", want: "6"},
		{name: "workstation", cpe: "cpe:/o:redhat:enterprise_linux:7::workstation", want: "7"},
		{name: "computenode", cpe: "cpe:/o:redhat:rhel_eus:6.7::computenode", want: "6"},
		{name: "server of rhel_els", cpe: "cpe:/o:redhat:rhel_els:6::server", want: "6"},
		{name: "crb", cpe: "cpe:/a:redhat:rhel_eus:9.4::crb", want: "9"},
		{name: "nfv", cpe: "cpe:/a:redhat:enterprise_linux:8::nfv", want: "8"},
		{name: "realtime", cpe: "cpe:/a:redhat:rhel_eus:9.4::realtime", want: "9"},
		{name: "highavailability", cpe: "cpe:/a:redhat:rhel_eus:9.4::highavailability", want: "9"},
		{name: "resilientstorage", cpe: "cpe:/a:redhat:rhel_eus_long_life:8.4::resilientstorage", want: "8"},
		{name: "sap", cpe: "cpe:/a:redhat:rhel_e4s:9.2::sap", want: "9"},
		{name: "sap_hana", cpe: "cpe:/a:redhat:enterprise_linux:8::sap_hana", want: "8"},
		{name: "extensions", cpe: "cpe:/a:redhat:enterprise_linux:9::extensions", want: "9"},
		{name: "fastdatapath", cpe: "cpe:/o:redhat:enterprise_linux:9::fastdatapath", want: ""},
		{name: "hypervisor", cpe: "cpe:/o:redhat:enterprise_linux:7::hypervisor", want: ""},
		{name: "hypervisor of rhel_els", cpe: "cpe:/o:redhat:rhel_els:7::hypervisor", want: ""},
		{name: "hypervisor_power", cpe: "cpe:/o:redhat:enterprise_linux:7::hypervisor_power", want: ""},
		{name: "supplementary", cpe: "cpe:/a:redhat:enterprise_linux:8::supplementary", want: ""},
		{name: "unknown variant", cpe: "cpe:/a:redhat:enterprise_linux:9::nosuchvariant", wantErr: cve.ErrUnknownVariant},
		{name: "update part", cpe: "cpe:/o:redhat:enterprise_linux:9:ga", wantErr: cve.ErrUnknownVariant},
		{name: "part after the variant", cpe: "cpe:/a:redhat:enterprise_linux:9::crb:en", wantErr: cve.ErrUnknownVariant},
		{name: "layered product", cpe: "cpe:/a:redhat:logging:5.8::el9", want: ""},
		{name: "add-on", cpe: "cpe:/a:redhat:rhel_software_collections:3::el7", want: ""},
		{name: "add-on without channel suffix", cpe: "cpe:/a:redhat:rhel_extras:6", want: ""},
		{name: "not redhat", cpe: "cpe:/o:fedoraproject:fedora:40", want: ""},
		{name: "not RHEL with no version", cpe: "cpe:/a:redhat:jbosseapxp", want: ""},
		{name: "vendor only", cpe: "cpe:/o:redhat", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cve.RHELMajor(tt.cpe)
			if (err != nil) != (tt.wantErr != nil) || (tt.wantErr != nil && !errors.Is(err, tt.wantErr)) {
				t.Errorf("RHELMajor() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("RHELMajor() = %q, want %q", got, tt.want)
			}
		})
	}
}

// A RHEL CPE with no version or an unknown major fails the extraction, unlike
// an unknown variant.
func TestRHELMajor_error(t *testing.T) {
	for _, cpe := range []string{
		"cpe:/a:redhat:enterprise_linux:11",
		"cpe:/o:redhat:rhel_els:",
		"cpe:/o:redhat:enterprise_linux",
		"cpe:/a:redhat:rhel_eus",
		"cpe:/a:redhat:rhel_eus:11.0",
		"cpe:/a:redhat:enterprise_linux:11::nfv",
	} {
		t.Run(cpe, func(t *testing.T) {
			got, err := cve.RHELMajor(cpe)
			if err == nil || errors.Is(err, cve.ErrUnknownVariant) {
				t.Errorf("RHELMajor() = (%q, %v), want an error other than ErrUnknownVariant", got, err)
			}
		})
	}
}

func TestBuildCriterion(t *testing.T) {
	unconverted := func(name string, reason affectedTypes.UnconvertedReason, published affectedTypes.Published) *criterionTypes.Criterion {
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
					Reason:    reason,
					Published: &published,
				},
			},
		}
	}

	type args struct {
		pkg         string
		cpe         string
		productName string
		advisory    string
	}
	tests := []struct {
		name    string
		args    args
		want    *criterionTypes.Criterion
		wantErr bool
	}{
		{
			name: "nevr",
			args: args{cpe: "cpe:/o:redhat:enterprise_linux:9", pkg: "curl-0:8.6.0-3.el9", productName: "Red Hat Enterprise Linux 9", advisory: "RHSA-2024:3501"},
			want: unconverted("curl", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "0:8.6.0-3.el9", Description: "Red Hat Enterprise Linux 9", URL: "https://access.redhat.com/errata/RHSA-2024:3501"}),
		},
		{
			name: "nevr with a non-zero epoch",
			args: args{cpe: "cpe:/o:redhat:enterprise_linux:7", pkg: "perl-4:5.16.3-299.el7_9", productName: "Red Hat Enterprise Linux 7", advisory: "RHSA-2021:0343"},
			want: unconverted("perl", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "4:5.16.3-299.el7_9", Description: "Red Hat Enterprise Linux 7", URL: "https://access.redhat.com/errata/RHSA-2021:0343"}),
		},
		{
			name: "nevr with a dotted name",
			args: args{cpe: "cpe:/a:redhat:enterprise_linux:8", pkg: "python3.12-0:3.12.5-2.el8_10", productName: "Red Hat Enterprise Linux 8", advisory: "RHSA-2024:6961"},
			want: unconverted("python3.12", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "0:3.12.5-2.el8_10", Description: "Red Hat Enterprise Linux 8", URL: "https://access.redhat.com/errata/RHSA-2024:6961"}),
		},
		{
			name: "nevr of an update stream",
			args: args{cpe: "cpe:/a:redhat:rhel_eus:9.0", pkg: "postgresql-0:13.13-1.el9_0", productName: "Red Hat Enterprise Linux 9.0 Extended Update Support", advisory: "RHSA-2024:1040"},
			want: unconverted("postgresql", affectedTypes.UnconvertedReasonNoRepository, affectedTypes.Published{Fixed: "0:13.13-1.el9_0", Description: "Red Hat Enterprise Linux 9.0 Extended Update Support", URL: "https://access.redhat.com/errata/RHSA-2024:1040"}),
		},
		{
			name: "rpm of a module",
			args: args{cpe: "cpe:/a:redhat:enterprise_linux:8", pkg: "bind-dyndb-ldap-32:11.6-4.module+el8.3.0+6872+cbd4f0dc", productName: "Red Hat Enterprise Linux 8", advisory: "RHSA-2020:4992"},
			want: unconverted("bind-dyndb-ldap", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "32:11.6-4.module+el8.3.0+6872+cbd4f0dc", Description: "Red Hat Enterprise Linux 8", URL: "https://access.redhat.com/errata/RHSA-2020:4992"}),
		},
		{
			name: "module build with a hex context",
			args: args{cpe: "cpe:/a:redhat:enterprise_linux:8", pkg: "php:7.4-8080020230118140634.cc342424", productName: "Red Hat Enterprise Linux 8", advisory: "RHSA-2023:2903"},
			want: unconverted("php:7.4", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "php:7.4-8080020230118140634.cc342424", Description: "Red Hat Enterprise Linux 8", URL: "https://access.redhat.com/errata/RHSA-2023:2903"}),
		},
		{
			name: "module build with a rhel9 context",
			args: args{cpe: "cpe:/a:redhat:enterprise_linux:9", pkg: "nodejs:18-9020020230531092345.rhel9", productName: "Red Hat Enterprise Linux 9", advisory: "RHSA-2023:3586"},
			want: unconverted("nodejs:18", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "nodejs:18-9020020230531092345.rhel9", Description: "Red Hat Enterprise Linux 9", URL: "https://access.redhat.com/errata/RHSA-2023:3586"}),
		},
		{
			name: "module build with a numeric context",
			args: args{cpe: "cpe:/a:redhat:enterprise_linux:9", pkg: "redis:7-9050020250115104757.9", productName: "Red Hat Enterprise Linux 9", advisory: "RHSA-2025:0692"},
			want: unconverted("redis:7", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "redis:7-9050020250115104757.9", Description: "Red Hat Enterprise Linux 9", URL: "https://access.redhat.com/errata/RHSA-2025:0692"}),
		},
		{
			name: "module build with a hyphenated stream of an update stream",
			args: args{cpe: "cpe:/a:redhat:rhel_aus:8.4", pkg: "virt:rhel-8040020210630104111.522a0ee4", productName: "Red Hat Enterprise Linux 8.4 Advanced Mission Critical Update Support", advisory: "RHBA-2021:2591"},
			want: unconverted("virt:rhel", affectedTypes.UnconvertedReasonNoRepository, affectedTypes.Published{Fixed: "virt:rhel-8040020210630104111.522a0ee4", Description: "Red Hat Enterprise Linux 8.4 Advanced Mission Critical Update Support", URL: "https://access.redhat.com/errata/RHBA-2021:2591"}),
		},
		{
			name: "RHEA advisory",
			args: args{cpe: "cpe:/o:redhat:enterprise_linux:7", pkg: "tcpdump-14:4.9.2-3.el7", productName: "Red Hat Enterprise Linux 7", advisory: "RHEA-2018:0705"},
			want: unconverted("tcpdump", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "14:4.9.2-3.el7", Description: "Red Hat Enterprise Linux 7", URL: "https://access.redhat.com/errata/RHEA-2018:0705"}),
		},
		{
			name: "no advisory",
			args: args{cpe: "cpe:/o:redhat:enterprise_linux:9", pkg: "curl-0:8.6.0-3.el9", productName: "Red Hat Enterprise Linux 9"},
			want: unconverted("curl", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "0:8.6.0-3.el9", Description: "Red Hat Enterprise Linux 9"}),
		},
		{
			name: "advisory of an unexpected format",
			args: args{cpe: "cpe:/o:redhat:enterprise_linux:9", pkg: "curl-0:8.6.0-3.el9", productName: "Red Hat Enterprise Linux 9", advisory: "https://access.redhat.com/errata/RHSA-2024:3501"},
			want: unconverted("curl", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "0:8.6.0-3.el9", Description: "Red Hat Enterprise Linux 9"}),
		},
		{
			name: "nevr of ELS",
			args: args{cpe: "cpe:/o:redhat:rhel_els:7", pkg: "perl-4:5.16.3-299.el7_9", productName: "Red Hat Enterprise Linux 7 Extended Lifecycle Support", advisory: "RHSA-2021:0343"},
			want: unconverted("perl", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "4:5.16.3-299.el7_9", Description: "Red Hat Enterprise Linux 7 Extended Lifecycle Support", URL: "https://access.redhat.com/errata/RHSA-2021:0343"}),
		},
		{
			name: "nevr of a minor release of the mainline",
			args: args{cpe: "cpe:/o:redhat:enterprise_linux:10.2", pkg: "curl-0:8.12.1-2.el10_2", productName: "Red Hat Enterprise Linux 10", advisory: "RHSA-2026:12345"},
			want: unconverted("curl", affectedTypes.UnconvertedReasonNoBinaryPackage, affectedTypes.Published{Fixed: "0:8.12.1-2.el10_2", Description: "Red Hat Enterprise Linux 10", URL: "https://access.redhat.com/errata/RHSA-2026:12345"}),
		},
		{
			name: "nevr of an update stream of a variant",
			args: args{cpe: "cpe:/o:redhat:enterprise_linux_eus:10.0::baseos", pkg: "curl-0:8.12.1-1.el10_0", productName: "Red Hat Enterprise Linux 10.0 Extended Update Support", advisory: "RHSA-2026:12345"},
			want: unconverted("curl", affectedTypes.UnconvertedReasonNoRepository, affectedTypes.Published{Fixed: "0:8.12.1-1.el10_0", Description: "Red Hat Enterprise Linux 10.0 Extended Update Support", URL: "https://access.redhat.com/errata/RHSA-2026:12345"}),
		},
		{name: "container image", args: args{pkg: "rhel9/toolbox:9.4-12.1725906880", productName: "Red Hat Enterprise Linux 9", advisory: "RHBA-2024:6450"}},
		{name: "container image with an rpm-like tag", args: args{pkg: "rhel10/podman:7:5.8.2-9.el10_2", productName: "Red Hat Enterprise Linux 10", advisory: "RHSA-2026:12345"}},
		{name: "container image like a module build", args: args{pkg: "rhel9/flatpak-sdk:el9-9040020240312160503.1730252513", productName: "Red Hat Enterprise Linux 9", advisory: "RHSA-2024:12345"}},
		{name: "kpatch-patch", args: args{pkg: "kpatch-patch", productName: "Red Hat Enterprise Linux 8", advisory: "RHSA-2023:1659"}},
		{name: "nevr without epoch", args: args{pkg: "ruby3-3-main-3.3.10-23.1.hum1"}, wantErr: true},
		{name: "bare name", args: args{pkg: "wildfly-undertow"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cve.BuildCriterion(tt.args.pkg, tt.args.cpe, tt.args.productName, tt.args.advisory)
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
		pkg   string
		query vcTypes.QuerySource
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
			pkg:   "redis:7-9050020250115104757.9",
			query: vcTypes.QuerySource{Family: ecosystemTypes.EcosystemTypeRedHat, Name: "redis:7", Version: "0:0-0"},
		},
	} {
		t.Run(tt.pkg, func(t *testing.T) {
			c, err := cve.BuildCriterion(tt.pkg, "cpe:/o:redhat:enterprise_linux:9", "Red Hat Enterprise Linux 9", "RHSA-2026:00000")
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
