package cvrf_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/microsoft/cvrf"
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	kbcTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/kbcriterion"
	vcTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	affectedrangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	packageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	binaryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/binary"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
	fetchcvrf "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/cvrf"
)

func TestBuildFixedBuildCriterion(t *testing.T) {
	type args struct {
		cveID         string
		productName   string
		rawFixedBuild string
	}
	tests := []struct {
		name    string
		args    args
		want    *criterionTypes.Criterion
		wantErr bool
	}{
		{
			name: "SQL Server 2022 CU 24",
			args: args{
				cveID:         "CVE-2026-32176",
				productName:   "Microsoft SQL Server 2022 for x64-based Systems (CU 24)",
				rawFixedBuild: "16.0.4250.1",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2022 for x64-based Systems (CU 24)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "16.0.4250.1"}},
						Fixed: []string{"16.0.4250.1"},
					},
				},
			},
		},
		{
			name: "SQL Server 2025 CU3",
			args: args{
				cveID:         "CVE-2026-32176",
				productName:   "Microsoft SQL Server 2025 for x64-based Systems (CU3)",
				rawFixedBuild: "17.0.4030.1",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2025 for x64-based Systems (CU3)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "17.0.4030.1"}},
						Fixed: []string{"17.0.4030.1"},
					},
				},
			},
		},
		{
			name: "SQL Server 2025 CU10 spelled without the parentheses (2026-Nov)",
			args: args{
				cveID:         "CVE-2026-116929",
				productName:   "Microsoft SQL Server 2025 for x64-based Systems CU10",
				rawFixedBuild: "17.0.5045.3",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2025 for x64-based Systems CU10"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "17.0.5045.3"}},
						Fixed: []string{"17.0.5045.3"},
					},
				},
			},
		},
		{
			name: "Microsoft Defender Antimalware Platform",
			args: args{
				cveID:         "CVE-2026-33825",
				productName:   "Microsoft Defender Antimalware Platform",
				rawFixedBuild: "4.18.26030.3011",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Defender Antimalware Platform"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDefenderWindows,
						Range: []affectedrangeTypes.Range{{LessThan: "4.18.26030.3011"}},
						Fixed: []string{"4.18.26030.3011"},
					},
				},
			},
		},
		{
			name: "CVE-2026-32077 Windows Server 2012 R2 IE Cumulative 1.000 skipped",
			args: args{
				cveID:         "CVE-2026-32077",
				productName:   "Windows Server 2012 R2",
				rawFixedBuild: "1.000",
			},
			want: nil,
		},
		{
			name: "CVE-2026-32077 Windows Server 2012 R2 Server Core IE Cumulative 1.000 skipped",
			args: args{
				cveID:         "CVE-2026-32077",
				productName:   "Windows Server 2012 R2 (Server Core installation)",
				rawFixedBuild: "1.000",
			},
			want: nil,
		},
		{
			name: "Microsoft Office 365 for Mac",
			args: args{
				cveID:         "CVE-2026-44817",
				productName:   "Microsoft Office 365 for Mac",
				rawFixedBuild: "16.110.26061317",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Office 365 for Mac"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftOfficeMac,
						Range: []affectedrangeTypes.Range{{LessThan: "16.110.26061317"}},
						Fixed: []string{"16.110.26061317"},
					},
				},
			},
		},
		{
			name: "Branch-leaked Win11 21H2 x64 FixedBuild applies override end-to-end (CVE-2023-21817)",
			args: args{
				cveID:         "CVE-2023-21817",
				productName:   "Windows 11 Version 21H2 for x64-based Systems",
				rawFixedBuild: "10.0.22621.1574",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Windows 11 Version 21H2 for x64-based Systems"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftWindows,
						Range: []affectedrangeTypes.Range{{LessThan: "10.0.22000.1574"}},
						Fixed: []string{"10.0.22000.1574"},
					},
				},
			},
		},
		{
			name: "SQL Server 2022 CU 25",
			args: args{
				cveID:         "CVE-2026-47295",
				productName:   "Microsoft SQL Server 2022 for x64-based Systems (CU 25)",
				rawFixedBuild: "16.0.4262.2",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2022 for x64-based Systems (CU 25)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "16.0.4262.2"}},
						Fixed: []string{"16.0.4262.2"},
					},
				},
			},
		},
		{
			name: "SQL Server 2025 CU6",
			args: args{
				cveID:         "CVE-2026-47296",
				productName:   "Microsoft SQL Server 2025 for x64-based Systems (CU6)",
				rawFixedBuild: "17.0.4060.2",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2025 for x64-based Systems (CU6)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "17.0.4060.2"}},
						Fixed: []string{"17.0.4060.2"},
					},
				},
			},
		},
		{
			name: "Visual Studio 2026 Version 18.7",
			args: args{
				cveID:         "CVE-2026-47300",
				productName:   "Microsoft Visual Studio 2026 Version 18.7",
				rawFixedBuild: "18.7.4",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Visual Studio 2026 Version 18.7"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftVisualStudio,
						Range: []affectedrangeTypes.Range{{LessThan: "18.7.4"}},
						Fixed: []string{"18.7.4"},
					},
				},
			},
		},
		{
			name: "CVE-2026-50480 Windows Server 2012 IE Cumulative 1.000 skipped",
			args: args{
				cveID:         "CVE-2026-50480",
				productName:   "Windows Server 2012",
				rawFixedBuild: "1.000",
			},
			want: nil,
		},
		{
			name: "CVE-2026-50480 Windows Server 2012 R2 IE Cumulative 1.000 skipped",
			args: args{
				cveID:         "CVE-2026-50480",
				productName:   "Windows Server 2012 R2",
				rawFixedBuild: "1.000",
			},
			want: nil,
		},
		{
			name: "Visual Studio 2026 Version 18.8",
			args: args{
				cveID:         "CVE-2026-62871",
				productName:   "Microsoft Visual Studio 2026 Version 18.8",
				rawFixedBuild: "18.8.3",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Visual Studio 2026 Version 18.8"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftVisualStudio,
						Range: []affectedrangeTypes.Range{{LessThan: "18.8.3"}},
						Fixed: []string{"18.8.3"},
					},
				},
			},
		},
		{
			name: "Visual Studio 2026 Version 18.9",
			args: args{
				cveID:         "CVE-2025-70873",
				productName:   "Microsoft Visual Studio 2026 Version 18.9",
				rawFixedBuild: "18.9.3",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Visual Studio 2026 Version 18.9"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftVisualStudio,
						Range: []affectedrangeTypes.Range{{LessThan: "18.9.3"}},
						Fixed: []string{"18.9.3"},
					},
				},
			},
		},
		{
			name: "SQL Server 2022 CU 26",
			args: args{
				cveID:         "CVE-2026-47297",
				productName:   "Microsoft SQL Server 2022 for x64-based Systems (CU 26)",
				rawFixedBuild: "16.0.4275.2",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2022 for x64-based Systems (CU 26)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "16.0.4275.2"}},
						Fixed: []string{"16.0.4275.2"},
					},
				},
			},
		},
		{
			name: "SQL Server 2025 CU8",
			args: args{
				cveID:         "CVE-2026-47297",
				productName:   "Microsoft SQL Server 2025 for x64-based Systems (CU8)",
				rawFixedBuild: "17.0.4085.5",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2025 for x64-based Systems (CU8)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "17.0.4085.5"}},
						Fixed: []string{"17.0.4085.5"},
					},
				},
			},
		},
		{
			name: "SQL Server Management Studio 22",
			args: args{
				cveID:         "CVE-2026-65669",
				productName:   "SQL Server Management Studio 22",
				rawFixedBuild: "22.8.2",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "SQL Server Management Studio 22"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "22.1.12023.21"}},
						Fixed: []string{"22.1.12023.21"},
					},
				},
			},
		},
		{
			name: "comma-separated FixedBuild on a non-SDK product skipped",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 8.0 runtime installed on Windows",
				rawFixedBuild: "8.0.130, 8.0.424",
			},
			want: nil,
		},
		{
			name: ".NET runtime with an SDK version fails (an override on the runtime name; a Vendor Fix with one gets the SDK name)",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 10.0 runtime installed on Windows",
				rawFixedBuild: "10.0.402",
			},
			wantErr: true,
		},
		{
			name: ".NET 11.0 runtime installed on Windows (parseable FixedBuild reaches the new switch entry)",
			args: args{
				cveID:         "CVE-2026-58649",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0.1",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 11.0 runtime installed on Windows"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreRuntime,
						Range: []affectedrangeTypes.Range{{LessThan: "11.0.1"}},
						Fixed: []string{"11.0.1"},
					},
				},
			},
		},
		{
			name: ".NET 11.0 runtime installed on Linux (parseable FixedBuild reaches the new switch entry)",
			args: args{
				cveID:         "CVE-2026-58649",
				productName:   ".NET 11.0 runtime installed on Linux",
				rawFixedBuild: "11.0.1",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 11.0 runtime installed on Linux"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreRuntime,
						Range: []affectedrangeTypes.Range{{LessThan: "11.0.1"}},
						Fixed: []string{"11.0.1"},
					},
				},
			},
		},
		{
			name: ".NET 11.0 runtime installed on Mac OS (parseable FixedBuild reaches the new switch entry)",
			args: args{
				cveID:         "CVE-2026-58649",
				productName:   ".NET 11.0 runtime installed on Mac OS",
				rawFixedBuild: "11.0.1",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 11.0 runtime installed on Mac OS"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreRuntime,
						Range: []affectedrangeTypes.Range{{LessThan: "11.0.1"}},
						Fixed: []string{"11.0.1"},
					},
				},
			},
		},
		{
			name: ".NET 11.0 prerelease tag skipped (CVE-2026-58649)",
			args: args{
				cveID:         "CVE-2026-58649",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0 RC1",
			},
			want: nil,
		},
		{
			name: "RC tag followed by more text is not skipped",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0 RC1 build 3",
			},
			wantErr: true,
		},
		{
			name: "RC tag without a number is not skipped",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0 RC",
			},
			wantErr: true,
		},
		{
			name: "repeated RC tag is not skipped",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0 RC1 RC2",
			},
			wantErr: true,
		},
		{
			name: "RC tag after a malformed dotted number is not skipped",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11..0 RC1",
			},
			wantErr: true,
		},
		{
			name: "RC tag after a non-numeric prefix is not skipped",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0 build RC1",
			},
			wantErr: true,
		},
		{
			name: "Edge for Windows (2026-Aug) uses the Edge range type",
			args: args{
				cveID:         "CVE-2026-66798",
				productName:   "Microsoft Edge for Windows",
				rawFixedBuild: "152.0.4191.52",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Edge for Windows"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftEdge,
						Range: []affectedrangeTypes.Range{{LessThan: "152.0.4191.53"}},
						Fixed: []string{"152.0.4191.53"},
					},
				},
			},
		},
		{
			name: "Edge for Android uses the Edge range type",
			args: args{
				cveID:         "CVE-2026-0385",
				productName:   "Microsoft Edge for Android",
				rawFixedBuild: "146.0.3856.59",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Edge for Android"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftEdge,
						Range: []affectedrangeTypes.Range{{LessThan: "146.0.3856.59"}},
						Fixed: []string{"146.0.3856.59"},
					},
				},
			},
		},
		{
			name: "unknown Edge platform product is not skipped",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   "Microsoft Edge for ChromeOS",
				rawFixedBuild: "152.0.4191.53",
			},
			wantErr: true,
		},
		{
			name: "space typo without an override is not skipped",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   "Microsoft Edge (Chromium-based)",
				rawFixedBuild: "96.0 1954.29",
			},
			wantErr: true,
		},
		{
			name: ".NET 11.0 runtime rc compared (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-58280",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0.0-rc.2",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 11.0 runtime installed on Windows"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreRuntime,
						Range: []affectedrangeTypes.Range{{LessThan: "11.0.0-rc.2"}},
						Fixed: []string{"11.0.0-rc.2"},
					},
				},
			},
		},
		{
			name: ".NET 11.0 runtime rc with build suffix compared (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-105016",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0.0-rc.2.26504.105",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 11.0 runtime installed on Windows"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreRuntime,
						Range: []affectedrangeTypes.Range{{LessThan: "11.0.0-rc.2.26504.105"}},
						Fixed: []string{"11.0.0-rc.2.26504.105"},
					},
				},
			},
		},
		{
			name: ".NET 11.0 SDK rc on a runtime product fails",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0.100-rc.2",
			},
			wantErr: true,
		},
		{
			name: "semver rc tag without a number is not skipped",
			args: args{
				cveID:         "CVE-2026-58280",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0.0-rc",
			},
			wantErr: true,
		},
		{
			name: "semver rc tag followed by a non-numeric suffix is not skipped",
			args: args{
				cveID:         "CVE-2026-58280",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0.0-rc.2-final",
			},
			wantErr: true,
		},
		{
			name: "servicing suffix without an override is not skipped",
			args: args{
				cveID:         "CVE-2026-58280",
				productName:   ".NET 11.0 runtime installed on Windows",
				rawFixedBuild: "11.0.0-servicing.26504.105",
			},
			wantErr: true,
		},
		{
			name: "Windows 11 Version 26H2 x64 (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-100200",
				productName:   "Windows 11 Version 26H2 for x64-based Systems",
				rawFixedBuild: "10.0.26300.9711",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Windows 11 Version 26H2 for x64-based Systems"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftWindows,
						Range: []affectedrangeTypes.Range{{LessThan: "10.0.26300.9711"}},
						Fixed: []string{"10.0.26300.9711"},
					},
				},
			},
		},
		{
			name: "Windows 11 Version 26H2 ARM64 (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-100200",
				productName:   "Windows 11 Version 26H2 for ARM64-based Systems",
				rawFixedBuild: "10.0.26300.9711",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Windows 11 Version 26H2 for ARM64-based Systems"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftWindows,
						Range: []affectedrangeTypes.Range{{LessThan: "10.0.26300.9711"}},
						Fixed: []string{"10.0.26300.9711"},
					},
				},
			},
		},
		{
			name: "Visual Studio 2026 Version 18.10 (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-102869",
				productName:   "Microsoft Visual Studio 2026 Version 18.10",
				rawFixedBuild: "18.10.4",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Visual Studio 2026 Version 18.10"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftVisualStudio,
						Range: []affectedrangeTypes.Range{{LessThan: "18.10.4"}},
						Fixed: []string{"18.10.4"},
					},
				},
			},
		},
		{
			name: "Visual Studio 2026 Version 18.11 (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-102870",
				productName:   "Microsoft Visual Studio 2026 Version 18.11",
				rawFixedBuild: "18.11.2",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Visual Studio 2026 Version 18.11"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftVisualStudio,
						Range: []affectedrangeTypes.Range{{LessThan: "18.11.2"}},
						Fixed: []string{"18.11.2"},
					},
				},
			},
		},
		{
			name: "Visual Studio 2026 Version 18.12 Insiders tag skipped (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-102870",
				productName:   "Microsoft Visual Studio 2026 Version 18.12",
				rawFixedBuild: "18.12 Insiders 3",
			},
			want: nil,
		},
		{
			name: "Visual Studio 2026 Version 18.13 (2026-Dec)",
			args: args{
				cveID:         "CVE-2026-105519",
				productName:   "Microsoft Visual Studio 2026 Version 18.13",
				rawFixedBuild: "18.13.1",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Visual Studio 2026 Version 18.13"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftVisualStudio,
						Range: []affectedrangeTypes.Range{{LessThan: "18.13.1"}},
						Fixed: []string{"18.13.1"},
					},
				},
			},
		},
		{
			name: ".NET source-build Linux tarballs not detected (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-114148",
				productName:   ".NET source-build Linux tarballs (all archive types)",
				rawFixedBuild: "10.0.403-servicing.26523.112",
			},
			want: nil,
		},
		{
			name: "Visual Studio 2019 Version 16.11 (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-102870",
				productName:   "Microsoft Visual Studio 2019 Version 16.11",
				rawFixedBuild: "16.11.61",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Visual Studio 2019 Version 16.11"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftVisualStudio,
						Range: []affectedrangeTypes.Range{{LessThan: "16.11.61"}},
						Fixed: []string{"16.11.61"},
					},
				},
			},
		},
		{
			name: ".NET 8.0 runtime version (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-105016",
				productName:   ".NET 8.0 runtime installed on Windows",
				rawFixedBuild: "8.0.32",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 8.0 runtime installed on Windows"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreRuntime,
						Range: []affectedrangeTypes.Range{{LessThan: "8.0.32"}},
						Fixed: []string{"8.0.32"},
					},
				},
			},
		},
		{
			name: ".NET 10.0 SDK under the old name",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 10.0 installed on Windows",
				rawFixedBuild: "10.0.403",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 10.0 installed on Windows"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreSDK,
						Range: []affectedrangeTypes.Range{{GreaterEqual: "10.0.400", LessThan: "10.0.403"}},
						Fixed: []string{"10.0.403"},
					},
				},
			},
		},
		{
			name: ".NET SDK feature band pair split per band",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 8.0 installed on Linux",
				rawFixedBuild: "8.0.130, 8.0.424",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 8.0 installed on Linux"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreSDK,
						Range: []affectedrangeTypes.Range{{GreaterEqual: "8.0.100", LessThan: "8.0.130"}, {GreaterEqual: "8.0.400", LessThan: "8.0.424"}},
						Fixed: []string{"8.0.130", "8.0.424"},
					},
				},
			},
		},
		{
			name: ".NET SDK band left out by CVRF completed (CVE-2026-96238)",
			args: args{
				cveID:         "CVE-2026-96238",
				productName:   ".NET 9.0 installed on Windows",
				rawFixedBuild: "9.0.122",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 9.0 installed on Windows"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreSDK,
						Range: []affectedrangeTypes.Range{{GreaterEqual: "9.0.100", LessThan: "9.0.122"}, {GreaterEqual: "9.0.300", LessThan: "9.0.319"}},
						Fixed: []string{"9.0.122", "9.0.319"},
					},
				},
			},
		},
		{
			name: ".NET SDK first release of a band fixes the band before it",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 10.0 installed on Mac OS",
				rawFixedBuild: "10.0.111, 10.0.400",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 10.0 installed on Mac OS"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreSDK,
						Range: []affectedrangeTypes.Range{{GreaterEqual: "10.0.100", LessThan: "10.0.111"}, {GreaterEqual: "10.0.300", LessThan: "10.0.400"}},
						Fixed: []string{"10.0.111", "10.0.400"},
					},
				},
			},
		},
		{
			name: ".NET SDK X.Y.100 fixes the prereleases of X.Y, X.Y.200 covers no released band",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 installed on Linux",
				rawFixedBuild: "11.0.100, 11.0.200",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 11.0 installed on Linux"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreSDK,
						Range: []affectedrangeTypes.Range{{LessThan: "11.0.100"}},
						Fixed: []string{"11.0.100"},
					},
				},
			},
		},
		{
			name: ".NET SDK X.Y.200 covers no released band",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 installed on Linux",
				rawFixedBuild: "11.0.200",
			},
			want: nil,
		},
		{
			name: ".NET SDK X.Y.200 does not retire the 1xx band",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 installed on Windows",
				rawFixedBuild: "11.0.105, 11.0.200",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 11.0 installed on Windows"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreSDK,
						Range: []affectedrangeTypes.Range{{GreaterEqual: "11.0.100", LessThan: "11.0.105"}},
						Fixed: []string{"11.0.105"},
					},
				},
			},
		},
		{
			name: ".NET SDK rc of X.Y.100 covers every SDK of X.Y below it",
			args: args{
				cveID:         "CVE-2026-102870",
				productName:   ".NET 11.0 installed on Linux",
				rawFixedBuild: "11.0.100-rc.3",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 11.0 installed on Linux"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreSDK,
						Range: []affectedrangeTypes.Range{{LessThan: "11.0.100-rc.3"}},
						Fixed: []string{"11.0.100-rc.3"},
					},
				},
			},
		},
		{
			name: ".NET SDK rc with build suffix covers every SDK of X.Y below it (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-70197",
				productName:   ".NET 11.0 installed on Windows",
				rawFixedBuild: "11.0.100-rc.3.26522.148",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 11.0 installed on Windows"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreSDK,
						Range: []affectedrangeTypes.Range{{LessThan: "11.0.100-rc.3.26522.148"}},
						Fixed: []string{"11.0.100-rc.3.26522.148"},
					},
				},
			},
		},
		{
			name: ".NET SDK prerelease tag skipped (CVE-2026-58649)",
			args: args{
				cveID:         "CVE-2026-58649",
				productName:   ".NET 11.0 installed on Linux",
				rawFixedBuild: "11.0 RC1",
			},
			want: nil,
		},
		{
			name: ".NET SDK rc of another band fails",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 installed on Linux",
				rawFixedBuild: "11.0.200-rc.1",
			},
			wantErr: true,
		},
		{
			name: ".NET SDK preview of X.Y.100 covers every SDK of X.Y below it",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 installed on Linux",
				rawFixedBuild: "11.0.100-preview.7.24407.12",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 11.0 installed on Linux"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreSDK,
						Range: []affectedrangeTypes.Range{{LessThan: "11.0.100-preview.7.24407.12"}},
						Fixed: []string{"11.0.100-preview.7.24407.12"},
					},
				},
			},
		},
		{
			name: ".NET SDK prerelease other than preview or rc fails",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 11.0 installed on Linux",
				rawFixedBuild: "11.0.100-alpha.1.24407.12",
			},
			wantErr: true,
		},
		{
			name: ".NET SDK servicing build fails",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 10.0 installed on Linux",
				rawFixedBuild: "10.0.403-servicing.26523.112",
			},
			wantErr: true,
		},
		{
			name: ".NET SDK with a runtime version fails",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 8.0 installed on Windows",
				rawFixedBuild: "8.0.32",
			},
			wantErr: true,
		},
		{
			name: ".NET runtime version list under the SDK name fails (not renamed by vendorFixProductName)",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 10.0 installed on Windows",
				rawFixedBuild: "10.0.15, 10.0.16",
			},
			wantErr: true,
		},
		{
			name: ".NET runtime version from the SDK name (2026-Nov, see vendorFixProductName)",
			args: args{
				cveID:         "CVE-2026-109475",
				productName:   ".NET 10.0 runtime installed on Mac OS",
				rawFixedBuild: "10.0.15",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 10.0 runtime installed on Mac OS"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreRuntime,
						Range: []affectedrangeTypes.Range{{LessThan: "10.0.15"}},
						Fixed: []string{"10.0.15"},
					},
				},
			},
		},
		{
			name: ".NET runtime preview compared (CVE-2026-109478)",
			args: args{
				cveID:         "CVE-2026-109478",
				productName:   ".NET 9.0 runtime installed on Linux",
				rawFixedBuild: "9.0.0-preview.4.24266.19",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: ".NET 9.0 runtime installed on Linux"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftDotNetCoreRuntime,
						Range: []affectedrangeTypes.Range{{LessThan: "9.0.0-preview.4.24266.19"}},
						Fixed: []string{"9.0.0-preview.4.24266.19"},
					},
				},
			},
		},
		{
			name: ".NET runtime preview without a number fails",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 9.0 runtime installed on Linux",
				rawFixedBuild: "9.0.0-preview",
			},
			wantErr: true,
		},
		{
			name: ".NET runtime preview followed by a non-numeric suffix fails",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 9.0 runtime installed on Linux",
				rawFixedBuild: "9.0.0-preview.4-final",
			},
			wantErr: true,
		},
		{
			name: ".NET runtime prerelease other than preview or rc fails",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   ".NET 9.0 runtime installed on Linux",
				rawFixedBuild: "9.0.0-alpha.1.24266.19",
			},
			wantErr: true,
		},
		{
			name: "Insiders tag without a number is not skipped",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   "Microsoft Visual Studio 2026 Version 18.12",
				rawFixedBuild: "18.12 Insiders",
			},
			wantErr: true,
		},
		{
			name: "SQL Server 2022 CU27 (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-65674",
				productName:   "Microsoft SQL Server 2022 for x64-based Systems (CU27)",
				rawFixedBuild: "16.0.4305.5",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2022 for x64-based Systems (CU27)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "16.0.4305.5"}},
						Fixed: []string{"16.0.4305.5"},
					},
				},
			},
		},
		{
			name: "SQL Server 2025 CU9 (2026-Oct)",
			args: args{
				cveID:         "CVE-2026-65674",
				productName:   "Microsoft SQL Server 2025 for x64-based Systems (CU9)",
				rawFixedBuild: "17.0.5015.4",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2025 for x64-based Systems (CU9)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "17.0.5015.4"}},
						Fixed: []string{"17.0.5015.4"},
					},
				},
			},
		},
		{
			name: "CVE-2021-34448 Windows 7 IE Cumulative 1.001 skipped",
			args: args{
				cveID:         "CVE-2021-34448",
				productName:   "Windows 7 for 32-bit Systems Service Pack 1",
				rawFixedBuild: "1.001",
			},
			want: nil,
		},
		{
			name: "CVE-2021-40444 Windows Server 2012 R2 Server Core IE Cumulative 1.001 skipped",
			args: args{
				cveID:         "CVE-2021-40444",
				productName:   "Windows Server 2012 R2 (Server Core installation)",
				rawFixedBuild: "1.001",
			},
			want: nil,
		},
		{
			name: "Microsoft Office 2010 Service Pack 2 (32-bit editions)",
			args: args{
				cveID:         "CVE-2021-24108",
				productName:   "Microsoft Office 2010 Service Pack 2 (32-bit editions)",
				rawFixedBuild: "14.0.7266.5000",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Office 2010 Service Pack 2 (32-bit editions)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftOfficeWindows,
						Range: []affectedrangeTypes.Range{{LessThan: "14.0.7266.5000"}},
						Fixed: []string{"14.0.7266.5000"},
					},
				},
			},
		},
		{
			name: "Microsoft Excel 2010 Service Pack 2 (64-bit editions)",
			args: args{
				cveID:         "CVE-2021-27053",
				productName:   "Microsoft Excel 2010 Service Pack 2 (64-bit editions)",
				rawFixedBuild: "14.0.7266.5000",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Excel 2010 Service Pack 2 (64-bit editions)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftOfficeWindows,
						Range: []affectedrangeTypes.Range{{LessThan: "14.0.7266.5000"}},
						Fixed: []string{"14.0.7266.5000"},
					},
				},
			},
		},
		{
			name: "Microsoft PowerPoint 2010 Service Pack 2 (32-bit editions)",
			args: args{
				cveID:         "CVE-2021-27056",
				productName:   "Microsoft PowerPoint 2010 Service Pack 2 (32-bit editions)",
				rawFixedBuild: "14.0.7266.5000",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft PowerPoint 2010 Service Pack 2 (32-bit editions)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftOfficeWindows,
						Range: []affectedrangeTypes.Range{{LessThan: "14.0.7266.5000"}},
						Fixed: []string{"14.0.7266.5000"},
					},
				},
			},
		},
		{
			name: "Microsoft Office Web Apps 2013 Service Pack 1",
			args: args{
				cveID:         "CVE-2021-27057",
				productName:   "Microsoft Office Web Apps 2013 Service Pack 1",
				rawFixedBuild: "15.0.5327.1000",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Office Web Apps 2013 Service Pack 1"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftOfficeWindows,
						Range: []affectedrangeTypes.Range{{LessThan: "15.0.5327.1000"}},
						Fixed: []string{"15.0.5327.1000"},
					},
				},
			},
		},
		{
			name: "Microsoft Exchange Server 2010 Service Pack 3",
			args: args{
				cveID:         "CVE-2021-26857",
				productName:   "Microsoft Exchange Server 2010 Service Pack 3",
				rawFixedBuild: "14.03.0513.000",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Exchange Server 2010 Service Pack 3"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftExchange,
						Range: []affectedrangeTypes.Range{{LessThan: "14.03.0513.000"}},
						Fixed: []string{"14.03.0513.000"},
					},
				},
			},
		},
		{
			name: "Microsoft Exchange Server 2016 Cumulative Update 18",
			args: args{
				cveID:         "CVE-2021-26855",
				productName:   "Microsoft Exchange Server 2016 Cumulative Update 18",
				rawFixedBuild: "15.01.2106.013",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Exchange Server 2016 Cumulative Update 18"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftExchange,
						Range: []affectedrangeTypes.Range{{LessThan: "15.01.2106.013"}},
						Fixed: []string{"15.01.2106.013"},
					},
				},
			},
		},
		{
			name: "Microsoft Exchange Server 2019 RTM",
			args: args{
				cveID:         "CVE-2021-26855",
				productName:   "Microsoft Exchange Server 2019",
				rawFixedBuild: "15.02.0221.018",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Exchange Server 2019"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftExchange,
						Range: []affectedrangeTypes.Range{{LessThan: "15.02.0221.018"}},
						Fixed: []string{"15.02.0221.018"},
					},
				},
			},
		},
		{
			name: "CVE-2021-26855 Exchange Server 2019 CU1 bogus 15.1-series FixedBuild corrected",
			args: args{
				cveID:         "CVE-2021-26855",
				productName:   "Microsoft Exchange Server 2019 Cumulative Update 1",
				rawFixedBuild: "15.01.1979.006",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Exchange Server 2019 Cumulative Update 1"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftExchange,
						Range: []affectedrangeTypes.Range{{LessThan: "15.02.0330.011"}},
						Fixed: []string{"15.02.0330.011"},
					},
				},
			},
		},
		{
			name: "CVE-2021-26858 Exchange Server 2019 CU4 swapped FixedBuild corrected",
			args: args{
				cveID:         "CVE-2021-26858",
				productName:   "Microsoft Exchange Server 2019 Cumulative Update 4",
				rawFixedBuild: "15.02.0659.012",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Exchange Server 2019 Cumulative Update 4"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftExchange,
						Range: []affectedrangeTypes.Range{{LessThan: "15.02.0529.013"}},
						Fixed: []string{"15.02.0529.013"},
					},
				},
			},
		},
		{
			name: "CVE-2021-27065 Exchange Server 2019 CU6 swapped FixedBuild corrected",
			args: args{
				cveID:         "CVE-2021-27065",
				productName:   "Microsoft Exchange Server 2019 Cumulative Update 6",
				rawFixedBuild: "15.02.0529.013",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Exchange Server 2019 Cumulative Update 6"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftExchange,
						Range: []affectedrangeTypes.Range{{LessThan: "15.02.0659.012"}},
						Fixed: []string{"15.02.0659.012"},
					},
				},
			},
		},
		{
			name: "Exchange Server Subscription Edition CU1 (2026-Dec)",
			args: args{
				cveID:         "CVE-2026-118155",
				productName:   "Microsoft Exchange Server Subscription Edition CU1",
				rawFixedBuild: "15.02.2956.006",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Exchange Server Subscription Edition CU1"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftExchange,
						Range: []affectedrangeTypes.Range{{LessThan: "15.02.2956.006"}},
						Fixed: []string{"15.02.2956.006"},
					},
				},
			},
		},
		{
			name: "Internet Explorer 11 on Windows 10 Version 1903 for x64-based Systems",
			args: args{
				cveID:         "CVE-2021-26411",
				productName:   "Internet Explorer 11 on Windows 10 Version 1903 for x64-based Systems",
				rawFixedBuild: "10.0.18363.1440",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Internet Explorer 11 on Windows 10 Version 1903 for x64-based Systems"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftWindows,
						Range: []affectedrangeTypes.Range{{LessThan: "10.0.18363.1440"}},
						Fixed: []string{"10.0.18363.1440"},
					},
				},
			},
		},
		{
			name: "SQL Server 2022 CU28 (2026-Dec)",
			args: args{
				cveID:         "CVE-2026-124234",
				productName:   "Microsoft SQL Server 2022 for x64-based Systems (CU28)",
				rawFixedBuild: "16.0.4335.5",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2022 for x64-based Systems (CU28)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "16.0.4335.5"}},
						Fixed: []string{"16.0.4335.5"},
					},
				},
			},
		},
		{
			name: "SQL Server 2025 CU11 (2026-Dec)",
			args: args{
				cveID:         "CVE-2026-67649",
				productName:   "Microsoft SQL Server 2025 for x64-based Systems (CU11)",
				rawFixedBuild: "17.0.5075.4",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft SQL Server 2025 for x64-based Systems (CU11)"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftSQLServer,
						Range: []affectedrangeTypes.Range{{LessThan: "17.0.5075.4"}},
						Fixed: []string{"17.0.5075.4"},
					},
				},
			},
		},
		{
			name: "Defender for Endpoint EDR sensor on Windows 11 FixedBuild without a revision left unconverted (CVE-2026-127994)",
			args: args{
				cveID:         "CVE-2026-127994",
				productName:   "Microsoft Defender for Endpoint EDR sensor on Windows 11",
				rawFixedBuild: "10.8451",
			},
			want: nil,
		},
		{
			name: "Defender for Endpoint EDR sensor on Windows 11 FixedBuild without a revision fails without an override",
			args: args{
				cveID:         "CVE-2099-0001",
				productName:   "Microsoft Defender for Endpoint EDR sensor on Windows 11",
				rawFixedBuild: "10.8451",
			},
			wantErr: true,
		},
		{
			name: "Defender for Endpoint EDR sensor on Windows 11 corrected build is not overridden",
			args: args{
				cveID:         "CVE-2026-127994",
				productName:   "Microsoft Defender for Endpoint EDR sensor on Windows 11",
				rawFixedBuild: "10.8451.22439",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeVersion,
				Version: &vcTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
					Package: packageTypes.Package{
						Type:   packageTypes.PackageTypeBinary,
						Binary: &binaryTypes.Package{Name: "Microsoft Defender for Endpoint EDR sensor on Windows 11"},
					},
					Affected: &affectedTypes.Affected{
						Type:  affectedrangeTypes.RangeTypeMicrosoftWindows,
						Range: []affectedrangeTypes.Range{{LessThan: "10.8451.22439"}},
						Fixed: []string{"10.8451.22439"},
					},
				},
			},
		},
		{
			name: "Defender for Identity not detected (2026-Dec)",
			args: args{
				cveID:         "CVE-2026-125568",
				productName:   "Microsoft Defender for Identity",
				rawFixedBuild: "2.255.19347.63719",
			},
			want: nil,
		},
		{
			name: "Teams SDK package not detected (2026-Dec)",
			args: args{
				cveID:         "CVE-2026-139920",
				productName:   "Microsoft Teams SDK on @microsoft/teams-ai (NPM)",
				rawFixedBuild: "1.7.5",
			},
			want: nil,
		},
	}
	for _, productName := range []string{
		"Microsoft Teams SDK on @microsoft/teams (NPM)",
		"Microsoft Teams SDK on Microsoft.Teams.Apps (NuGet)",
		"Microsoft Teams SDK on microsoft-teams-apps (PyPI)",
	} {
		t.Run(productName, func(t *testing.T) {
			got, err := cvrf.BuildOverriddenFixedBuildCriterion("CVE-2026-139933", productName, "2.2.2")
			if err != nil || got != nil {
				t.Fatalf("expected no comparable fixed build, got %v, error %v", got, err)
			}
		})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cvrf.BuildOverriddenFixedBuildCriterion(tt.args.cveID, tt.args.productName, tt.args.rawFixedBuild)
			if (err != nil) != tt.wantErr {
				t.Errorf("BuildFixedBuildCriterion() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("BuildFixedBuildCriterion() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestFixedBuildOverrides(t *testing.T) {
	tests := []struct {
		name string
		key  [3]string
		want string
	}{
		{
			name: "CVE-2026-32077 Windows Server 2012 R2",
			key:  [3]string{"CVE-2026-32077", "Windows Server 2012 R2", "1.000"},
			want: "",
		},
		{
			name: "CVE-2026-32077 Windows Server 2012 R2 Server Core",
			key:  [3]string{"CVE-2026-32077", "Windows Server 2012 R2 (Server Core installation)", "1.000"},
			want: "",
		},
		{
			name: "CVE-2026-50480 Windows Server 2012",
			key:  [3]string{"CVE-2026-50480", "Windows Server 2012", "1.000"},
			want: "",
		},
		{
			name: "CVE-2026-50480 Windows Server 2012 Server Core",
			key:  [3]string{"CVE-2026-50480", "Windows Server 2012 (Server Core installation)", "1.000"},
			want: "",
		},
		{
			name: "CVE-2026-50480 Windows Server 2012 R2",
			key:  [3]string{"CVE-2026-50480", "Windows Server 2012 R2", "1.000"},
			want: "",
		},
		{
			name: "CVE-2026-50480 Windows Server 2012 R2 Server Core",
			key:  [3]string{"CVE-2026-50480", "Windows Server 2012 R2 (Server Core installation)", "1.000"},
			want: "",
		},
		{
			name: "CVE-2021-34446 Windows 7 32-bit",
			key:  [3]string{"CVE-2021-34446", "Windows 7 for 32-bit Systems Service Pack 1", "1.001"},
			want: "",
		},
		{
			name: "CVE-2021-34480 Windows 8.1 x64",
			key:  [3]string{"CVE-2021-34480", "Windows 8.1 for x64-based Systems", "1.001"},
			want: "",
		},
		{
			name: "CVE-2021-40444 Windows Server 2008 R2 Server Core",
			key:  [3]string{"CVE-2021-40444", "Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "1.001"},
			want: "",
		},
		// Branch-leaked Windows OS FixedBuild (sibling-servicing-branch leak in
		// CVRF Vendor Fix Remediation: rewrite only the third component of "10.0.X.Y"
		// to the product's known servicing-branch build major).
		{
			name: "Win11 21H2 x64 with 22H2 build major (CVE-2023-21817)",
			key:  [3]string{"CVE-2023-21817", "Windows 11 Version 21H2 for x64-based Systems", "10.0.22621.1574"},
			want: "10.0.22000.1574",
		},
		{
			name: "Win11 21H2 ARM64 with 22H2 build major (CVE-2023-21817)",
			key:  [3]string{"CVE-2023-21817", "Windows 11 Version 21H2 for ARM64-based Systems", "10.0.22621.1574"},
			want: "10.0.22000.1574",
		},
		{
			name: "Win11 22H2 x64 with 23H2 build major (CVE-2025-59220)",
			key:  [3]string{"CVE-2025-59220", "Windows 11 Version 22H2 for x64-based Systems", "10.0.22631.5909"},
			want: "10.0.22621.5909",
		},
		{
			name: "Win11 23H2 ARM64 with 22H2 build major (CVE-2023-35628)",
			key:  [3]string{"CVE-2023-35628", "Windows 11 Version 23H2 for ARM64-based Systems", "10.0.22621.2861"},
			want: "10.0.22631.2861",
		},
		{
			name: "Win11 24H2 x64 with 22H2 build major (CVE-2023-40547)",
			key:  [3]string{"CVE-2023-40547", "Windows 11 Version 24H2 for x64-based Systems", "10.0.22621.5189"},
			want: "10.0.26100.5189",
		},
		{
			name: "Win11 25H2 ARM64 with 24H2 build major (CVE-2026-25172)",
			key:  [3]string{"CVE-2026-25172", "Windows 11 Version 25H2 for ARM64-based Systems", "10.0.26100.7982"},
			want: "10.0.26200.7982",
		},
		{
			name: "Win Server 2025 with 25H2 build major (CVE-2025-49735)",
			key:  [3]string{"CVE-2025-49735", "Windows Server 2025", "10.0.26200.4349"},
			want: "10.0.26100.4349",
		},
		{
			name: "Win Server 2025 Server Core with 25H2 build major (CVE-2025-49735)",
			key:  [3]string{"CVE-2025-49735", "Windows Server 2025 (Server Core installation)", "10.0.26200.4349"},
			want: "10.0.26100.4349",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 1 Mar21SU (CVE-2021-26855)",
			key:  [3]string{"CVE-2021-26855", "Microsoft Exchange Server 2019 Cumulative Update 1", "15.01.1979.006"},
			want: "15.02.0330.011",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 4 Mar21SU (CVE-2021-26855)",
			key:  [3]string{"CVE-2021-26855", "Microsoft Exchange Server 2019 Cumulative Update 4", "15.02.0659.012"},
			want: "15.02.0529.013",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 6 Mar21SU (CVE-2021-26855)",
			key:  [3]string{"CVE-2021-26855", "Microsoft Exchange Server 2019 Cumulative Update 6", "15.02.0529.013"},
			want: "15.02.0659.012",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 1 Mar21SU (CVE-2021-26857)",
			key:  [3]string{"CVE-2021-26857", "Microsoft Exchange Server 2019 Cumulative Update 1", "15.01.1979.006"},
			want: "15.02.0330.011",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 4 Mar21SU (CVE-2021-26857)",
			key:  [3]string{"CVE-2021-26857", "Microsoft Exchange Server 2019 Cumulative Update 4", "15.02.0659.012"},
			want: "15.02.0529.013",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 6 Mar21SU (CVE-2021-26857)",
			key:  [3]string{"CVE-2021-26857", "Microsoft Exchange Server 2019 Cumulative Update 6", "15.02.0529.013"},
			want: "15.02.0659.012",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 1 Mar21SU (CVE-2021-26858)",
			key:  [3]string{"CVE-2021-26858", "Microsoft Exchange Server 2019 Cumulative Update 1", "15.01.1979.006"},
			want: "15.02.0330.011",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 4 Mar21SU (CVE-2021-26858)",
			key:  [3]string{"CVE-2021-26858", "Microsoft Exchange Server 2019 Cumulative Update 4", "15.02.0659.012"},
			want: "15.02.0529.013",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 6 Mar21SU (CVE-2021-26858)",
			key:  [3]string{"CVE-2021-26858", "Microsoft Exchange Server 2019 Cumulative Update 6", "15.02.0529.013"},
			want: "15.02.0659.012",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 1 Mar21SU (CVE-2021-27065)",
			key:  [3]string{"CVE-2021-27065", "Microsoft Exchange Server 2019 Cumulative Update 1", "15.01.1979.006"},
			want: "15.02.0330.011",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 4 Mar21SU (CVE-2021-27065)",
			key:  [3]string{"CVE-2021-27065", "Microsoft Exchange Server 2019 Cumulative Update 4", "15.02.0659.012"},
			want: "15.02.0529.013",
		},
		{
			name: "Exchange Server 2019 Cumulative Update 6 Mar21SU (CVE-2021-27065)",
			key:  [3]string{"CVE-2021-27065", "Microsoft Exchange Server 2019 Cumulative Update 6", "15.02.0529.013"},
			want: "15.02.0659.012",
		},
		{
			name: "Edge 2026-Jul Chromium 150.0.7871.46/47 batch (FixedBuild empty upstream)",
			key:  [3]string{"CVE-2026-14006", "Microsoft Edge (Chromium-based)", ""},
			want: "150.0.4078.48",
		},
		{
			name: "Edge 2026-Jul Chromium 150.0.7871.125 respin (FixedBuild empty upstream)",
			key:  [3]string{"CVE-2026-15764", "Microsoft Edge (Chromium-based)", ""},
			want: "150.0.4078.80",
		},
		{
			name: "Edge 2026-Aug platform product FixedBuild matching no release (CVE-2026-66798)",
			key:  [3]string{"CVE-2026-66798", "Microsoft Edge for Windows", "152.0.4191.52"},
			want: "152.0.4191.53",
		},
		{
			name: "Edge 2021-Nov typo maps to the Edge 96 branch (1054), not 1954",
			key:  [3]string{"CVE-2021-38005", "Microsoft Edge (Chromium-based)", "96.0 1954.29"},
			want: "96.0.1054.29",
		},
		{
			name: "Edge Stable FixedBuild carrying the Extended Stable version (CVE-2023-5217)",
			key:  [3]string{"CVE-2023-5217", "Microsoft Edge (Chromium-based)", "116.0.1938.98"},
			want: "117.0.2045.47",
		},
		{
			name: "Edge Extended Stable FixedBuild carrying the Chromium version (CVE-2024-2883)",
			key:  [3]string{"CVE-2024-2883", "Microsoft Edge (Chromium-based) Extended Stable", "122.0.6261.148"},
			want: "122.0.2365.113",
		},
		{
			name: "Win11 24H2 ARM64 hotpatch tagged 10.0.26200.x (CVE-2026-62727)",
			key:  [3]string{"CVE-2026-62727", "Windows 11 Version 24H2 for ARM64-based Systems", "10.0.26200.9106"},
			want: "10.0.26100.9106",
		},
		{
			name: ".NET Core 2.1 CVE-2020-1108, re-released in 2.1.19 (releases.json cve-list, FixedBuild empty upstream)",
			key:  [3]string{"CVE-2020-1108", ".NET Core 2.1", ""},
			want: "2.1.19",
		},
		{
			name: "Visual Studio 2017 15.9 CVE-2018-8599 (15.9 release notes, FixedBuild empty upstream)",
			key:  [3]string{"CVE-2018-8599", "Microsoft Visual Studio 2017 Version 15.9", ""},
			want: "15.9.4",
		},
		{
			name: "Visual Studio 2019 16.6 CVE-2020-1147 (16.6 release notes spell it CVE-CVE-2020-1147)",
			key:  [3]string{"CVE-2020-1147", "Microsoft Visual Studio 2019 Version 16.6", ""},
			want: "16.6.4",
		},
		{
			name: "Visual Studio 2019 16.0 CVE-2020-1108, re-released in 16.0.15 (16.0 release notes, FixedBuild empty upstream)",
			key:  [3]string{"CVE-2020-1108", "Microsoft Visual Studio 2019 Version 16.0", ""},
			want: "16.0.15",
		},
		{
			name: "Visual Studio 2019 16.5 CVE-2020-1161 (16.5 release notes, FixedBuild empty upstream)",
			key:  [3]string{"CVE-2020-1161", "Microsoft Visual Studio 2019 Version 16.5", ""},
			want: "16.5.5",
		},
		{
			name: "Teams for Android 2026-Nov numeric prefix (CVE-2026-116926)",
			key:  [3]string{"CVE-2026-116926", "Microsoft Teams for Android", "1416/1.0.0.2026202302"},
			want: "1.0.0.2026202302",
		},
		{
			name: "Visual Studio 2017 15.9 row carrying a Teams for Android FixedBuild (CVE-2026-111497)",
			key:  [3]string{"CVE-2026-111497", "Microsoft Visual Studio 2017 Version 15.9", "1416/1.0.0.2026202302"},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := cvrf.FixedBuildOverride(tt.key[0], tt.key[1], tt.key[2])
			if !ok {
				t.Errorf("cvrfOverrides missing overrideFixedBuild / overrideNoFixedBuild %v", tt.key)
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("cvrfOverrides %v mismatch (-want +got):\n%s", tt.key, diff)
			}
		})
	}
}

func TestBuildUnconvertedCriterion(t *testing.T) {
	type args struct {
		cveID         string
		productName   string
		rawFixedBuild string
		description   string
		url           string
	}
	unconverted := func(product, fixed, description, url string) *criterionTypes.Criterion {
		return &criterionTypes.Criterion{
			Type: criterionTypes.CriterionTypeVersion,
			Version: &vcTypes.Criterion{
				Vulnerable: true,
				FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
				Package: packageTypes.Package{
					Type:   packageTypes.PackageTypeBinary,
					Binary: &binaryTypes.Package{Name: product},
				},
				Affected: &affectedTypes.Affected{
					Type:      affectedrangeTypes.RangeTypeUnconverted,
					Published: &affectedTypes.Published{Fixed: fixed, Description: description, URL: url},
				},
			},
		}
	}
	tests := []struct {
		name    string
		args    args
		want    *criterionTypes.Criterion
		wantErr bool
	}{
		{
			name: "Office Click-to-Run, FixedBuild is a URL",
			args: args{cveID: "CVE-2023-36767", productName: "Microsoft Office LTSC 2021 for 64-bit editions", rawFixedBuild: "https://aka.ms/OfficeSecurityReleases", description: "Click to Run"},
			want: unconverted("Microsoft Office LTSC 2021 for 64-bit editions", "https://aka.ms/OfficeSecurityReleases", "Click to Run", ""),
		},
		{
			name: "Visual Studio Insiders tag",
			args: args{cveID: "CVE-2026-70197", productName: "Microsoft Visual Studio 2026 Version 18.12", rawFixedBuild: "18.12 Insiders 3", description: "Release Notes", url: "https://learn.microsoft.com/en-us/visualstudio/releases/2026/release-history"},
			want: unconverted("Microsoft Visual Studio 2026 Version 18.12", "18.12 Insiders 3", "Release Notes", "https://learn.microsoft.com/en-us/visualstudio/releases/2026/release-history"),
		},
		{
			name: ".NET SDK release-candidate tag",
			args: args{cveID: "CVE-2026-58649", productName: ".NET 11.0 installed on Windows", rawFixedBuild: "11.0 RC1"},
			want: unconverted(".NET 11.0 installed on Windows", "11.0 RC1", "", ""),
		},
		{
			name: "FixedBuild kept as published, not as cleaned",
			args: args{cveID: "CVE-2026-58649", productName: ".NET 11.0 installed on Windows", rawFixedBuild: " Fixed Version 11.0 RC1. "},
			want: unconverted(".NET 11.0 installed on Windows", "Fixed Version 11.0 RC1.", "", ""),
		},
		{
			name: "release notes without a FixedBuild on a version-compared product",
			args: args{cveID: "CVE-2020-1161", productName: "Microsoft Visual Studio 2017 Version 15.9", description: " Release Notes "},
			want: unconverted("Microsoft Visual Studio 2017 Version 15.9", "", "Release Notes", ""),
		},
		{
			name: "malformed FixedBuild on a version-compared product",
			args: args{cveID: "CVE-2025-49731", productName: "Microsoft Teams for Desktop", rawFixedBuild: "25060212643", description: "Release Notes"},
			want: unconverted("Microsoft Teams for Desktop", "25060212643", "Release Notes", ""),
		},
		{
			name: "product detected by KB elsewhere, with a version that has no range type",
			args: args{cveID: "CVE-2023-36785", productName: "Microsoft ODBC Driver 17 for SQL Server on Windows", rawFixedBuild: "17.10.5.1", description: "Release Notes"},
			want: unconverted("Microsoft ODBC Driver 17 for SQL Server on Windows", "17.10.5.1", "Release Notes", ""),
		},
		{
			name: "product without a range type",
			args: args{cveID: "CVE-2023-36785", productName: "Microsoft ODBC Driver 17 for SQL Server on Linux", rawFixedBuild: "17.10.5.1", description: "Release Notes"},
			want: unconverted("Microsoft ODBC Driver 17 for SQL Server on Linux", "17.10.5.1", "Release Notes", ""),
		},
		{
			name: "commit row without a FixedBuild",
			args: args{cveID: "CVE-2017-11770", productName: ".NET Core 1.0", description: "Commit", url: "https://github.com/dotnet/corefx/commit/x"},
			want: unconverted(".NET Core 1.0", "", "Commit", "https://github.com/dotnet/corefx/commit/x"),
		},
		{
			name: ".NET SDK feature band that covers no released band",
			args: args{cveID: "CVE-2026-00000", productName: ".NET 10.0 installed on Windows", rawFixedBuild: "10.0.200"},
		},
		{
			name: "fixedBuildOverrides entry of \"\" acknowledges the gap",
			args: args{cveID: "CVE-2026-32077", productName: "Windows Server 2012 R2", rawFixedBuild: "1.000"},
		},
		{
			name:    "unlisted product of a detection family fails",
			args:    args{cveID: "CVE-2026-00000", productName: "Microsoft Visual Studio 2019 Version 16.12", rawFixedBuild: "16.12.1"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cvrf.BuildUnconvertedCriterion(tt.args.cveID, tt.args.productName, tt.args.rawFixedBuild, tt.args.description, tt.args.url)
			if (err != nil) != tt.wantErr {
				t.Errorf("buildUnconvertedCriterion() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("buildUnconvertedCriterion() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestBuildKBCriterion(t *testing.T) {
	type args struct {
		product string
		kbID    string
	}
	tests := []struct {
		name string
		args args
		want *criterionTypes.Criterion
	}{
		{
			name: "numeric KB ID returns criterion",
			args: args{
				product: "Windows 10 Version 1709 for x64-based Systems",
				kbID:    "4284819",
			},
			want: &criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeKB,
				KB: &kbcTypes.Criterion{
					Product: "Windows 10 Version 1709 for x64-based Systems",
					KBID:    "4284819",
				},
			},
		},
		{
			name: "empty KB ID returns nil",
			args: args{
				product: "Windows 10 Version 1709 for x64-based Systems",
				kbID:    "",
			},
			want: nil,
		},
		{
			name: "non-numeric KB ID (advisory) returns nil",
			args: args{
				product: "Windows 10 Version 1709 for x64-based Systems",
				kbID:    "ADV200002",
			},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := cvrf.BuildKBCriterion(tt.args.product, tt.args.kbID)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("BuildKBCriterion() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestVendorFixProductName(t *testing.T) {
	type args struct {
		productName   string
		rawFixedBuild string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		// ".NET X installed on <OS>"
		{
			name: "runtime version under the name CVRF used up to 2026-May named the runtime (CVE-2026-69304)",
			args: args{productName: ".NET 8.0 installed on Windows", rawFixedBuild: "8.0.31"},
			want: ".NET 8.0 runtime installed on Windows",
		},
		{
			name: "runtime version under the SDK name named the runtime (CVE-2026-109475, 2026-Nov)",
			args: args{productName: ".NET 10.0 installed on Mac OS", rawFixedBuild: "10.0.15"},
			want: ".NET 10.0 runtime installed on Mac OS",
		},
		{
			name: "runtime GA version named the runtime (CVE-2026-114151, 2026-Nov)",
			args: args{productName: ".NET 11.0 installed on Windows", rawFixedBuild: "11.0.0"},
			want: ".NET 11.0 runtime installed on Windows",
		},
		{
			name: "runtime preview named the runtime (CVE-2026-109478)",
			args: args{productName: ".NET 9.0 installed on Linux", rawFixedBuild: "9.0.0-preview.4.24266.19"},
			want: ".NET 9.0 runtime installed on Linux",
		},
		{
			name: "runtime servicing build named the runtime, whose criterion fails on it",
			args: args{productName: ".NET 11.0 installed on Windows", rawFixedBuild: "11.0.0-servicing.26504.105"},
			want: ".NET 11.0 runtime installed on Windows",
		},
		{
			name: "SDK feature band kept on the SDK in the same product as a runtime fix (CVE-2026-114151)",
			args: args{productName: ".NET 10.0 installed on Windows", rawFixedBuild: "10.0.115"},
			want: ".NET 10.0 installed on Windows",
		},
		{
			name: "SDK feature band pair kept on the SDK",
			args: args{productName: ".NET 8.0 installed on Linux", rawFixedBuild: "8.0.130, 8.0.424"},
			want: ".NET 8.0 installed on Linux",
		},
		{
			name: "runtime and SDK versions mixed in one FixedBuild kept on the SDK, whose criterion fails on them",
			args: args{productName: ".NET 10.0 installed on Windows", rawFixedBuild: "10.0.15, 10.0.115"},
			want: ".NET 10.0 installed on Windows",
		},
		{
			name: "several runtime versions in one FixedBuild kept on the SDK, whose criterion fails on them",
			args: args{productName: ".NET 10.0 installed on Windows", rawFixedBuild: "10.0.15, 10.0.16"},
			want: ".NET 10.0 installed on Windows",
		},
		{
			name: "release-candidate tag keeps the name CVRF lists",
			args: args{productName: ".NET 11.0 installed on Linux", rawFixedBuild: "11.0 RC1"},
			want: ".NET 11.0 installed on Linux",
		},
		{
			name: "no FixedBuild keeps the name CVRF lists",
			args: args{productName: ".NET 10.0 installed on Linux", rawFixedBuild: ""},
			want: ".NET 10.0 installed on Linux",
		},
		// ".NET X runtime installed on <OS>"
		{
			name: "runtime version under the runtime name kept on the runtime (CVE-2026-105016)",
			args: args{productName: ".NET 8.0 runtime installed on Windows", rawFixedBuild: "8.0.32"},
			want: ".NET 8.0 runtime installed on Windows",
		},
		{
			name: "runtime preview under the runtime name kept on the runtime",
			args: args{productName: ".NET 9.0 runtime installed on Mac OS", rawFixedBuild: "9.0.0-preview.4.24266.19"},
			want: ".NET 9.0 runtime installed on Mac OS",
		},
		{
			name: "SDK feature band under the runtime name named the SDK (CVE-2026-70161, 2026-Oct)",
			args: args{productName: ".NET 10.0 runtime installed on Windows", rawFixedBuild: "10.0.402"},
			want: ".NET 10.0 installed on Windows",
		},
		{
			name: "SDK feature band pair under the runtime name named the SDK (CVE-2026-58649, 2026-Sep)",
			args: args{productName: ".NET 8.0 runtime installed on Linux", rawFixedBuild: "8.0.130, 8.0.424"},
			want: ".NET 8.0 installed on Linux",
		},
		{
			name: "SDK prerelease under the runtime name named the SDK (CVE-2026-70161, 2026-Oct)",
			args: args{productName: ".NET 11.0 runtime installed on Windows", rawFixedBuild: "11.0.100-rc.2"},
			want: ".NET 11.0 installed on Windows",
		},
		{
			name: "several runtime versions under the runtime name named the SDK, whose criterion fails on them",
			args: args{productName: ".NET 10.0 runtime installed on Windows", rawFixedBuild: "10.0.15, 10.0.16"},
			want: ".NET 10.0 installed on Windows",
		},
		{
			name: "FixedBuild naming no .NET version under the runtime name named the SDK, whose criterion fails on it",
			args: args{productName: ".NET 10.0 runtime installed on Windows", rawFixedBuild: "https://dotnet.microsoft.com/download/dotnet/10.0"},
			want: ".NET 10.0 installed on Windows",
		},
		{
			name: "release-candidate tag keeps the runtime name CVRF lists (CVE-2026-58649, 2026-Sep)",
			args: args{productName: ".NET 11.0 runtime installed on Windows", rawFixedBuild: "11.0 RC1"},
			want: ".NET 11.0 runtime installed on Windows",
		},
		{
			name: "no FixedBuild keeps the runtime name CVRF lists",
			args: args{productName: ".NET 10.0 runtime installed on Linux", rawFixedBuild: ""},
			want: ".NET 10.0 runtime installed on Linux",
		},
		// microsoftutil.NormalizeProductName first
		{
			name: "name normalized before the runtime and the SDK are told apart",
			args: args{productName: ".NET 8.0  installed on Windows", rawFixedBuild: "8.0.31"},
			want: ".NET 8.0 runtime installed on Windows",
		},
		{
			name: "name normalized and kept when the FixedBuild has no version",
			args: args{productName: ".NET 8.0  installed on Windows", rawFixedBuild: ""},
			want: ".NET 8.0 installed on Windows",
		},
		// other products
		{
			name: ".NET 6.0 under the old name kept (runtime range type)",
			args: args{productName: ".NET 6.0 installed on Windows", rawFixedBuild: "6.0.36"},
			want: ".NET 6.0 installed on Windows",
		},
		{
			name: ".NET 8.0 without a platform kept (runtime range type)",
			args: args{productName: ".NET 8.0", rawFixedBuild: "8.0.10"},
			want: ".NET 8.0",
		},
		{
			name: "not a .NET product",
			args: args{productName: "Windows Server 2025", rawFixedBuild: "10.0.26100.32860"},
			want: "Windows Server 2025",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cvrf.VendorFixProductName(tt.args.productName, tt.args.rawFixedBuild); got != tt.want {
				t.Errorf("VendorFixProductName(%q, %q) = %q, want %q", tt.args.productName, tt.args.rawFixedBuild, got, tt.want)
			}
		})
	}
}

func TestDotNetProductNames(t *testing.T) {
	tests := []struct {
		name    string
		runtime string
		sdk     string
		ok      bool
	}{
		{name: ".NET 8.0 runtime installed on Windows", runtime: ".NET 8.0 runtime installed on Windows", sdk: ".NET 8.0 installed on Windows", ok: true},
		{name: ".NET 8.0 installed on Windows", runtime: ".NET 8.0 runtime installed on Windows", sdk: ".NET 8.0 installed on Windows", ok: true},
		{name: ".NET 10.0 runtime installed on Mac OS", runtime: ".NET 10.0 runtime installed on Mac OS", sdk: ".NET 10.0 installed on Mac OS", ok: true},
		{name: ".NET 11.0 installed on Linux", runtime: ".NET 11.0 runtime installed on Linux", sdk: ".NET 11.0 installed on Linux", ok: true},
		{name: ".NET 6.0 installed on Windows"},
		{name: ".NET 8.0"},
		{name: ".NET Core 3.1"},
		{name: ".NET 12.0 installed on Windows"},
		{name: ".NET 12.0 runtime installed on Windows"},
		{name: "Windows Server 2025"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runtime, sdk, ok := cvrf.DotNetProductNames(tt.name)
			if runtime != tt.runtime || sdk != tt.sdk || ok != tt.ok {
				t.Errorf("DotNetProductNames(%q) = (%q, %q, %v), want (%q, %q, %v)", tt.name, runtime, sdk, ok, tt.runtime, tt.sdk, tt.ok)
			}
		})
	}

}

// TestCVRFOverrides guards the entries against typos that would make them
// silently miss or do something else (see validate), and against duplicates.
func TestCVRFOverrides(t *testing.T) {
	seen := make(map[string]struct{})
	fixedBuildKeys := make(map[[3]string]struct{})
	for _, o := range cvrf.CVRFOverrides {
		t.Run(o.String(), func(t *testing.T) {
			if err := o.Validate(); err != nil {
				t.Error("unexpected error:", err)
			}
			if _, ok := seen[o.String()]; ok {
				t.Errorf("duplicate override: %s", o)
			}
			seen[o.String()] = struct{}{}
			// Two fixed build overrides of one FixedBuild: only the first
			// takes effect.
			if k, ok := o.FixedBuildKey(); ok {
				if _, ok := fixedBuildKeys[k]; ok {
					t.Errorf("another overrideFixedBuild or overrideNoFixedBuild reads the same FixedBuild: %s", o)
				}
				fixedBuildKeys[k] = struct{}{}
			}
		})
	}
}

func TestValidateOverride(t *testing.T) {
	tests := []struct {
		name     string
		o        cvrf.Override
		hasError bool
	}{
		{
			name:     "unconverted fixed build requires a published value",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideUnconvertedFixedBuild, Product: "Windows Server 2012 R2"},
			hasError: true,
		},
		{
			name: "fixed build",
			o:    cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideFixedBuild, Product: "Windows Server 2012 R2", From: "1.000", FixedBuild: "6.3.9600.22080"},
		},
		{
			name: "add vendor fix with a KB only",
			o:    cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideAddVendorFix, Product: "Windows Server 2012 R2", KBID: "5000001"},
		},
		{
			name:     "entry ID without a CVE- or ADV prefix",
			o:        cvrf.Override{CVE: "2026-0001", Kind: cvrf.OverrideExcludeVulnerability},
			hasError: true,
		},
		{
			name:     "unknown kind",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Product: "Windows Server 2012 R2"},
			hasError: true,
		},
		{
			name:     "required field unset",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideRenameProduct, Product: "Microsoft Edge (Chromium-based)"},
			hasError: true,
		},
		{
			name:     "field of another kind set",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideExcludeVendorFix, Product: "Windows Server 2012 R2", KBID: "5000001", FixedBuild: "6.3.9600.22080"},
			hasError: true,
		},
		{
			name:     "rename to the same name",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideRenameProduct, Product: "Microsoft Edge for Android", RenameTo: "Microsoft Edge for Android"},
			hasError: true,
		},
		{
			name:     "fixed build equal to from",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideFixedBuild, Product: "Windows Server 2012 R2", From: "6.3.9600.22080", FixedBuild: "6.3.9600.22080"},
			hasError: true,
		},
		{
			name:     "add vendor fix with neither a KB nor a fixed build",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideAddVendorFix, Product: "Windows Server 2012 R2", Hotpatch: true},
			hasError: true,
		},
		{
			name:     "KB ID with a prefix",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideExcludeVendorFix, Product: "Windows Server 2012 R2", KBID: "KB5000001"},
			hasError: true,
		},
		{
			name:     "fixed build the product's range type rejects",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideAddProduct, Product: ".NET 10.0 runtime installed on Windows", FixedBuild: "10.0.402"},
			hasError: true,
		},
		{
			name:     "fixed build that gives no criterion, for a misspelt product",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideAddProduct, Product: "Microsoft Ofice 2019 for 32-bit editions", FixedBuild: "16.0.10417.20000"},
			hasError: true,
		},
		{
			name:     "fixed build not cleaned",
			o:        cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideFixedBuild, Product: "Windows Server 2012 R2", From: "1.000", FixedBuild: "6.3.9600.22080."},
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cvrf.ValidateOverride(tt.o)
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			default:
			}
		})
	}
}

func TestApplyOverrides(t *testing.T) {
	// products is the product tree of the document, which also names products
	// the entry does not list.
	products := map[string]string{
		"1": "Windows Server 2012 R2",
		"2": "Windows Server 2016",
		"3": "Microsoft Edge (Chromium-based)",
		"4": "Microsoft Edge for Android",
		"5": "Microsoft Teams for Desktop",
	}
	renamed := map[string]string{
		"1": "Windows Server 2012 R2",
		"2": "Windows Server 2016",
		"3": "Microsoft Edge for Android",
		"4": "Microsoft Edge for Android",
		"5": "Microsoft Teams for Desktop",
	}
	rename := cvrf.Override{CVE: "CVE-2026-0001", Kind: cvrf.OverrideRenameProduct, Product: "Microsoft Edge (Chromium-based)", RenameTo: "Microsoft Edge for Android"}

	tests := []struct {
		name      string
		overrides []cvrf.Override
		entry     string
		want      cvrf.AppliedOverrides
	}{
		{
			name:      "unconverted override splits only the matching product and preserves published builds",
			overrides: []cvrf.Override{{CVE: "CVE-2026-0001", Kind: cvrf.OverrideUnconvertedFixedBuild, Product: "Windows Server 2012 R2", From: "10.8451"}},
			entry:     `{"cve":"CVE-2026-0001","remediations":{"remediation":[{"type":"Vendor Fix","product_id":["1","2"],"fixed_build":"10.8451"},{"type":"Vendor Fix","product_id":["1"],"fixed_build":"10.8451.22439"}]}}`,
			want: cvrf.AppliedOverrides{
				Remediations: []cvrf.AppliedRemediation{
					{Type: "Vendor Fix", ProductID: []string{"2"}, FixedBuild: "10.8451", ListedFixedBuild: "10.8451"},
					{Type: "Vendor Fix", ProductID: []string{"1"}, ListedFixedBuild: "10.8451"},
					{Type: "Vendor Fix", ProductID: []string{"1"}, FixedBuild: "10.8451.22439", ListedFixedBuild: "10.8451.22439"},
				},
				Products: products,
			},
		},
		{
			name:      "rename of a product the entry names",
			overrides: []cvrf.Override{rename},
			entry:     `{"cve":"CVE-2026-0001","productstatuses":{"status":{"type":"Known Affected","product_id":["3"]}},"remediations":{"remediation":[{"type":"Vendor Fix","product_id":["3"],"fixed_build":"140.0.3485.71"}]}}`,
			want: cvrf.AppliedOverrides{
				Remediations: []cvrf.AppliedRemediation{{Type: "Vendor Fix", ProductID: []string{"3"}, FixedBuild: "140.0.3485.71", ListedFixedBuild: "140.0.3485.71"}},
				Products:     renamed,
			},
		},
		{
			name:      "rename of a product only the document's product tree names takes no effect",
			overrides: []cvrf.Override{rename},
			entry:     `{"cve":"CVE-2026-0001","productstatuses":{"status":{"type":"Known Affected","product_id":["4"]}},"remediations":{"remediation":[{"type":"Vendor Fix","product_id":["4"],"fixed_build":"140.0.3485.71"}]}}`,
			want: cvrf.AppliedOverrides{
				Remediations: []cvrf.AppliedRemediation{{Type: "Vendor Fix", ProductID: []string{"4"}, FixedBuild: "140.0.3485.71", ListedFixedBuild: "140.0.3485.71"}},
				Products:     renamed,
				Unused:       []string{`CVE-2026-0001 overrideRenameProduct product "Microsoft Edge (Chromium-based)" to "Microsoft Edge for Android"`},
			},
		},
		{
			name: "fixed build overrides read the FixedBuild CVRF lists, not one an override left",
			overrides: []cvrf.Override{
				{CVE: "CVE-2026-0001", Kind: cvrf.OverrideFixedBuild, Product: "Windows Server 2012 R2", From: "6.3.9600.1", FixedBuild: "6.3.9600.2"},
				{CVE: "CVE-2026-0001", Kind: cvrf.OverrideFixedBuild, Product: "Windows Server 2012 R2", From: "6.3.9600.2", FixedBuild: "6.3.9600.3"},
			},
			entry: `{"cve":"CVE-2026-0001","productstatuses":{"status":{"type":"Known Affected","product_id":["1"]}},"remediations":{"remediation":[{"type":"Vendor Fix","description":"5000001","product_id":["1"],"fixed_build":"6.3.9600.1"},{"type":"Vendor Fix","description":"5000002","product_id":["1"],"fixed_build":"6.3.9600.2"}]}}`,
			want: cvrf.AppliedOverrides{
				Remediations: []cvrf.AppliedRemediation{
					{Type: "Vendor Fix", ProductID: []string{"1"}, FixedBuild: "6.3.9600.2", ListedFixedBuild: "6.3.9600.1"},
					{Type: "Vendor Fix", ProductID: []string{"1"}, FixedBuild: "6.3.9600.3", ListedFixedBuild: "6.3.9600.2"},
				},
				Products: products,
			},
		},
		{
			name: "no fixed build from \"\" reads no FixedBuild an override dropped",
			overrides: []cvrf.Override{
				{CVE: "CVE-2026-0001", Kind: cvrf.OverrideNoFixedBuild, Product: "Windows Server 2012 R2", From: "1.000"},
				{CVE: "CVE-2026-0001", Kind: cvrf.OverrideNoFixedBuild, Product: "Windows Server 2012 R2"},
			},
			entry: `{"cve":"CVE-2026-0001","productstatuses":{"status":{"type":"Known Affected","product_id":["1"]}},"remediations":{"remediation":[{"type":"Vendor Fix","description":"5000001","product_id":["1"],"fixed_build":"1.000"}]}}`,
			want: cvrf.AppliedOverrides{
				Remediations: []cvrf.AppliedRemediation{{Type: "Vendor Fix", ProductID: []string{"1"}, ListedFixedBuild: "1.000"}},
				Products:     products,
				NoFixedBuild: []int{0},
				Unused:       []string{`CVE-2026-0001 overrideNoFixedBuild product "Windows Server 2012 R2" from ""`},
			},
		},
		{
			name:      "a Vendor Fix of several products is split, and the indexes after it move",
			overrides: []cvrf.Override{{CVE: "CVE-2026-0001", Kind: cvrf.OverrideNoFixedBuild, Product: "Windows Server 2012 R2", From: "1.000"}},
			entry:     `{"cve":"CVE-2026-0001","productstatuses":{"status":{"type":"Known Affected","product_id":["1","2"]}},"remediations":{"remediation":[{"type":"Vendor Fix","description":"5000001","product_id":["1","2"],"fixed_build":"1.000"},{"type":"Vendor Fix","description":"5000002","product_id":["2"],"fixed_build":"10.0.14393.2"}]}}`,
			want: cvrf.AppliedOverrides{
				Remediations: []cvrf.AppliedRemediation{
					{Type: "Vendor Fix", ProductID: []string{"2"}, FixedBuild: "1.000", ListedFixedBuild: "1.000"},
					{Type: "Vendor Fix", ProductID: []string{"1"}, ListedFixedBuild: "1.000"},
					{Type: "Vendor Fix", ProductID: []string{"2"}, FixedBuild: "10.0.14393.2", ListedFixedBuild: "10.0.14393.2"},
				},
				Products:     products,
				NoFixedBuild: []int{1},
			},
		},
		{
			name:      "fixed build from \"\" gives a product listed without a Vendor Fix the fix it lacks",
			overrides: []cvrf.Override{{CVE: "CVE-2026-0001", Kind: cvrf.OverrideFixedBuild, Product: "Windows Server 2012 R2", FixedBuild: "6.3.9600.2"}},
			entry:     `{"cve":"CVE-2026-0001","productstatuses":{"status":{"type":"Known Affected","product_id":["1"]}}}`,
			want: cvrf.AppliedOverrides{
				Remediations: []cvrf.AppliedRemediation{{Type: "Vendor Fix", ProductID: []string{"1"}, FixedBuild: "6.3.9600.2"}},
				Products:     products,
			},
		},
		{
			name:      "no fixed build from \"\" registers an Edge browser product listed without a Vendor Fix as unfixed",
			overrides: []cvrf.Override{{CVE: "CVE-2026-0001", Kind: cvrf.OverrideNoFixedBuild, Product: "Microsoft Edge (Chromium-based)"}},
			entry:     `{"cve":"CVE-2026-0001","productstatuses":{"status":{"type":"Known Affected","product_id":["3"]}}}`,
			want: cvrf.AppliedOverrides{
				Products: products,
				Unfixed:  []string{"3"},
			},
		},
		{
			name:      "no fixed build from \"\" takes no effect on another product, registered as unfixed anyway",
			overrides: []cvrf.Override{{CVE: "CVE-2026-0001", Kind: cvrf.OverrideNoFixedBuild, Product: "Microsoft Teams for Desktop"}},
			entry:     `{"cve":"CVE-2026-0001","productstatuses":{"status":{"type":"Known Affected","product_id":["5"]}}}`,
			want: cvrf.AppliedOverrides{
				Products: products,
				Unused:   []string{`CVE-2026-0001 overrideNoFixedBuild product "Microsoft Teams for Desktop" from ""`},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v fetchcvrf.Vulnerability
			if err := json.Unmarshal([]byte(tt.entry), &v); err != nil {
				t.Fatal("unexpected error:", err)
			}
			if diff := cmp.Diff(tt.want, cvrf.ApplyOverrides(tt.overrides, v, products)); diff != "" {
				t.Errorf("ApplyOverrides() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestIsHotpatchSubType(t *testing.T) {
	tests := []struct {
		name    string
		subType string
		want    bool
	}{
		{name: "Security Hotpatch Update", subType: "Security Hotpatch Update", want: true},
		{name: "SecurityHotpatchUpdate", subType: "SecurityHotpatchUpdate", want: true},
		{name: "Security HotPatch Update (2025-May)", subType: "Security HotPatch Update", want: true},
		{name: "AzureHotpatch (2023-Sep)", subType: "AzureHotpatch", want: true},
		{name: "Security Update", subType: "Security Update", want: false},
		{name: "Monthly Rollup", subType: "Monthly Rollup", want: false},
		{name: "empty", subType: "", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cvrf.IsHotpatchSubType(tt.subType); got != tt.want {
				t.Errorf("IsHotpatchSubType(%q) = %v, want %v", tt.subType, got, tt.want)
			}
		})
	}
}

func TestDotNetSDKFirstReleaseAccept(t *testing.T) {
	// CVE-2026-114151: CVRF fixes the .NET 11.0 SDK in 11.0.100, and the advisory
	// (dotnet/announcements#522) lists "11.0.100-preview.1 <= SDK < 11.0.100".
	const product = ".NET 11.0 installed on Windows"
	c, err := cvrf.BuildFixedBuildCriterion("CVE-2026-114151", product, "11.0.100")
	if err != nil {
		t.Fatalf("BuildFixedBuildCriterion() error = %v", err)
	}
	if c == nil || c.Version == nil {
		t.Fatalf("BuildFixedBuildCriterion() = %v, want a version criterion", c)
	}

	tests := []struct {
		version string
		want    bool
	}{
		{version: "11.0.100-preview.1.26104.118", want: true},
		{version: "11.0.100-rc.3.26522.148", want: true},
		{version: "11.0.100", want: false},
		{version: "11.0.101", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			got, err := c.Version.Accept(vcTypes.Query{Binary: &vcTypes.QueryBinary{Family: ecosystemTypes.EcosystemTypeMicrosoft, Name: product, Version: tt.version}}, nil)
			if err != nil {
				t.Fatalf("Accept() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("Accept(%q) = %v, want %v", tt.version, got, tt.want)
			}
		})
	}
}

func TestDotNetRuntimePreviewAccept(t *testing.T) {
	// CVE-2026-109478: CVRF fixes the .NET 9.0 runtime in 9.0.0-preview.4.24266.19,
	// before 9.0 shipped, so only the earlier 9.0 previews are affected.
	const product = ".NET 9.0 runtime installed on Windows"
	c, err := cvrf.BuildFixedBuildCriterion("CVE-2026-109478", product, "9.0.0-preview.4.24266.19")
	if err != nil {
		t.Fatalf("BuildFixedBuildCriterion() error = %v", err)
	}
	if c == nil || c.Version == nil {
		t.Fatalf("BuildFixedBuildCriterion() = %v, want a version criterion", c)
	}

	tests := []struct {
		version string
		want    bool
	}{
		{version: "9.0.0-preview.1.24080.9", want: true},
		{version: "9.0.0-preview.3.24172.9", want: true},
		{version: "9.0.0-preview.4.24266.19", want: false},
		{version: "9.0.0-preview.5.24306.7", want: false},
		{version: "9.0.0-rc.1.24431.7", want: false},
		{version: "9.0.0", want: false},
		{version: "9.0.23", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			got, err := c.Version.Accept(vcTypes.Query{Binary: &vcTypes.QueryBinary{Family: ecosystemTypes.EcosystemTypeMicrosoft, Name: product, Version: tt.version}}, nil)
			if err != nil {
				t.Fatalf("Accept() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("Accept(%q) = %v, want %v", tt.version, got, tt.want)
			}
		})
	}
}

func TestAppendConditionsKBPerProduct(t *testing.T) {
	const (
		tag     = ".NET 10.0 installed on Windows"
		runtime = ".NET 10.0 runtime installed on Windows"
		sdk     = ".NET 10.0 installed on Windows"
	)
	kb := func(product, kbID string) criterionTypes.Criterion {
		return criterionTypes.Criterion{Type: criterionTypes.CriterionTypeKB, KB: &kbcTypes.Criterion{Product: product, KBID: kbID}}
	}

	// CVE-2026-114151: the runtime and the SDK fixes of one product share KB5135241.
	m := make(map[ecosystemTypes.Ecosystem][]conditionTypes.Condition)
	cvrf.AppendConditions(m, tag, []criterionTypes.Criterion{kb(runtime, "5135241")})
	cvrf.AppendConditions(m, tag, []criterionTypes.Criterion{kb(sdk, "5135241")})
	// another KB of the runtime joins the runtime's AND (dual-track KBs)
	cvrf.AppendConditions(m, tag, []criterionTypes.Criterion{kb(runtime, "9999999")})

	conditions := m[ecosystemTypes.EcosystemTypeMicrosoft]
	if len(conditions) != 1 {
		t.Fatalf("got %d conditions, want 1", len(conditions))
	}
	want := criteriaTypes.Criteria{
		Operator: criteriaTypes.CriteriaOperatorTypeOR,
		Criterias: []criteriaTypes.Criteria{
			{Operator: criteriaTypes.CriteriaOperatorTypeAND, Criterions: []criterionTypes.Criterion{kb(runtime, "5135241"), kb(runtime, "9999999")}},
			{Operator: criteriaTypes.CriteriaOperatorTypeAND, Criterions: []criterionTypes.Criterion{kb(sdk, "5135241")}},
		},
	}
	if diff := cmp.Diff(want, conditions[0].Criteria); diff != "" {
		t.Errorf("criteria mismatch (-want +got):\n%s", diff)
	}

	tests := []struct {
		name  string
		query kbcTypes.Query
		want  bool
	}{
		{
			name:  "runtime only, KB unapplied",
			query: kbcTypes.Query{AcceptProducts: []string{runtime}, UnappliedKBs: []string{"5135241", "9999999"}},
			want:  true,
		},
		{
			name:  "SDK only, KB unapplied",
			query: kbcTypes.Query{AcceptProducts: []string{sdk}, UnappliedKBs: []string{"5135241"}},
			want:  true,
		},
		{
			name:  "runtime only, one of its dual-track KBs applied",
			query: kbcTypes.Query{AcceptProducts: []string{runtime}, UnappliedKBs: []string{"5135241"}},
			want:  false,
		},
		{
			name:  "runtime and SDK, KB applied",
			query: kbcTypes.Query{AcceptProducts: []string{runtime, sdk}},
			want:  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fca, err := conditions[0].Criteria.Accept(criterionTypes.Query{KB: &tt.query}, nil)
			if err != nil {
				t.Fatalf("Accept() error = %v", err)
			}
			got, err := fca.Affected()
			if err != nil {
				t.Fatalf("Affected() error = %v", err)
			}
			if got != tt.want {
				t.Errorf("Affected() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsKBCriteria(t *testing.T) {
	kb := criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeKB,
		KB:   &kbcTypes.Criterion{Product: "Windows Server 2025", KBID: "5087423"},
	}
	version := criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeVersion,
		Version: &vcTypes.Criterion{
			Vulnerable: true,
			Package: packageTypes.Package{
				Type:   packageTypes.PackageTypeBinary,
				Binary: &binaryTypes.Package{Name: "Windows Server 2025"},
			},
			Affected: &affectedTypes.Affected{
				Type:  affectedrangeTypes.RangeTypeMicrosoftWindows,
				Range: []affectedrangeTypes.Range{{LessThan: "10.0.26100.32860"}},
				Fixed: []string{"10.0.26100.32860"},
			},
		},
	}

	tests := []struct {
		name string
		ca   criteriaTypes.Criteria
		want bool
	}{
		{
			name: "AND of KB criterions",
			ca:   criteriaTypes.Criteria{Operator: criteriaTypes.CriteriaOperatorTypeAND, Criterions: []criterionTypes.Criterion{kb}},
			want: true,
		},
		{
			name: "freshly created empty AND",
			ca:   criteriaTypes.Criteria{Operator: criteriaTypes.CriteriaOperatorTypeAND},
			want: true,
		},
		{
			name: "gated version AND",
			ca:   criteriaTypes.Criteria{Operator: criteriaTypes.CriteriaOperatorTypeAND, Criterions: []criterionTypes.Criterion{kb, version}},
			want: false,
		},
		{
			name: "OR of KB criterions",
			ca:   criteriaTypes.Criteria{Operator: criteriaTypes.CriteriaOperatorTypeOR, Criterions: []criterionTypes.Criterion{kb}},
			want: false,
		},
		{
			name: "AND with nested criterias",
			ca: criteriaTypes.Criteria{
				Operator:   criteriaTypes.CriteriaOperatorTypeAND,
				Criterias:  []criteriaTypes.Criteria{{Operator: criteriaTypes.CriteriaOperatorTypeAND, Criterions: []criterionTypes.Criterion{kb}}},
				Criterions: []criterionTypes.Criterion{kb},
			},
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cvrf.IsKBCriteria(tt.ca); got != tt.want {
				t.Errorf("IsKBCriteria() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKBCumulativeTwins(t *testing.T) {
	type args struct {
		product string
		kbID    string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "Win10 1709 x64 Delta KB4284819 → Cumulative KB4284822 (CVE-2018-8234)",
			args: args{
				product: "Windows 10 Version 1709 for x64-based Systems",
				kbID:    "4284819",
			},
			want: "4284822",
		},
		{
			name: "Win10 1709 32-bit Delta KB4284819 → Cumulative KB4284822",
			args: args{
				product: "Windows 10 Version 1709 for 32-bit Systems",
				kbID:    "4284819",
			},
			want: "4284822",
		},
		{
			name: "Win7 x64 SP1 SecurityOnly KB4022722 → MonthlyRollup KB4022719",
			args: args{
				product: "Windows 7 for x64-based Systems Service Pack 1",
				kbID:    "4022722",
			},
			want: "4022719",
		},
		{
			name: "Server 2012 R2 SecurityOnly KB4019213 → MonthlyRollup KB4019215",
			args: args{
				product: "Windows Server 2012 R2",
				kbID:    "4019213",
			},
			want: "4019215",
		},
		{
			name: "Cumulative KB without twin (no entry) misses",
			args: args{
				product: "Windows 10 Version 1709 for x64-based Systems",
				kbID:    "4284822",
			},
			want: "",
		},
		{
			name: "Unrelated KB misses",
			args: args{
				product: "Microsoft SQL Server 2022 for x64-based Systems",
				kbID:    "9999999",
			},
			want: "",
		},
		{
			name: "Known KB but mismatched product (Win10 1607 entry queried with Win10 1709 product) misses",
			args: args{
				product: "Windows 10 Version 1709 for x64-based Systems",
				kbID:    "4019472",
			},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := cvrf.KBCumulativeTwins[[2]string{tt.args.product, tt.args.kbID}]
			if got != tt.want {
				t.Errorf("kbCumulativeTwins[{%q, %q}] = %q, want %q", tt.args.product, tt.args.kbID, got, tt.want)
			}
		})
	}
}

func TestCheckHotpatchBaselines(t *testing.T) {
	type args struct {
		entries  []cvrf.HotpatchEntry
		reviewed map[[2]string]struct{}
	}
	tests := []struct {
		name string
		args args
		want []string
	}{
		{
			name: "a hotpatch beside the cumulative update of its own release",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2026-23668",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5078737"}, FixedBuild: "10.0.20348.4830"},
							{Hotpatch: false, KBIDs: []string{"5078766"}, FixedBuild: "10.0.20348.4893"},
						},
					},
					{
						CVE:     "CVE-2026-20806",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5082142"}, FixedBuild: "10.0.20348.5020"},
						},
					},
					{
						CVE:     "CVE-2026-21530",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5087424"}, FixedBuild: "10.0.20348.5074"},
							{Hotpatch: false, KBIDs: []string{"5087545"}, FixedBuild: "10.0.20348.5139"},
						},
					},
				},
				reviewed: nil,
			},
			want: nil,
		},
		{
			name: "a hotpatch beside a cumulative update released after the next baseline",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2026-23668",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5078737"}, FixedBuild: "10.0.20348.4830"},
							{Hotpatch: false, KBIDs: []string{"5078766"}, FixedBuild: "10.0.20348.4893"},
						},
					},
					{
						CVE:     "CVE-2026-20806",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5082142"}, FixedBuild: "10.0.20348.5020"},
						},
					},
					{
						CVE:     "CVE-2026-21530",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5087424"}, FixedBuild: "10.0.20348.5074"},
							{Hotpatch: false, KBIDs: []string{"5087545"}, FixedBuild: "10.0.20348.5139"},
						},
					},
					{
						CVE:     "CVE-2026-42825",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5078737"}, FixedBuild: "10.0.20348.4830"},
							{Hotpatch: false, KBIDs: []string{"5087545"}, FixedBuild: "10.0.20348.5139"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2026-42825 (Windows Server 2022): hotpatch KB5078737 (10.0.20348.4830) beside KB5087545 (10.0.20348.5139), across KB5082142 (10.0.20348.5020)"},
		},
		{
			name: "a hotpatch beside the next baseline itself, which stays a baseline",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2024-49072",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5048800"}, FixedBuild: "10.0.20348.2908"},
							{Hotpatch: false, KBIDs: []string{"5048654"}, FixedBuild: "10.0.20348.2966"},
						},
					},
					{
						CVE:     "CVE-2024-49120",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5048800"}, FixedBuild: "10.0.20348.2908"},
							{Hotpatch: false, KBIDs: []string{"5049983"}, FixedBuild: "10.0.20348.3091"},
						},
					},
					{
						CVE:     "CVE-2025-21298",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5049983"}, FixedBuild: "10.0.20348.3091"},
						},
					},
					{
						CVE:     "CVE-2025-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5048800"}, FixedBuild: "10.0.20348.2908"},
							{Hotpatch: false, KBIDs: []string{"5051979"}, FixedBuild: "10.0.20348.3207"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2025-999999 (Windows Server 2022): hotpatch KB5048800 (10.0.20348.2908) beside KB5051979 (10.0.20348.3207), across KB5049983 (10.0.20348.3091)"},
		},
		{
			name: "a hotpatch that no entry lists beside its own cumulative update shows nothing beside the next baseline",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2024-49072",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5048654"}, FixedBuild: "10.0.20348.2966"},
						},
					},
					{
						CVE:     "CVE-2024-49120",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5048800"}, FixedBuild: "10.0.20348.2908"},
							{Hotpatch: false, KBIDs: []string{"5049983"}, FixedBuild: "10.0.20348.3091"},
						},
					},
					{
						CVE:     "CVE-2025-21298",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5049983"}, FixedBuild: "10.0.20348.3091"},
						},
					},
					{
						CVE:     "CVE-2025-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5048800"}, FixedBuild: "10.0.20348.2908"},
							{Hotpatch: false, KBIDs: []string{"5051979"}, FixedBuild: "10.0.20348.3207"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2024-49120 (Windows Server 2022): hotpatch KB5048800 (10.0.20348.2908) beside KB5049983 (10.0.20348.3091), across KB5048654 (10.0.20348.2966)", "CVE-2025-999999 (Windows Server 2022): hotpatch KB5048800 (10.0.20348.2908) beside KB5051979 (10.0.20348.3207), across KB5048654 (10.0.20348.2966), KB5049983 (10.0.20348.3091)"},
		},
		{
			name: "an entry of a baseline month listing the hotpatch and the cumulative update of the month before",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2025-59502",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
						},
					},
					{
						CVE:     "CVE-2025-24052",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-59505",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5068840"}, FixedBuild: "10.0.20348.4346"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2025-999999 (Windows Server 2022): hotpatch KB5065306 (10.0.20348.4106) beside KB5068787 (10.0.20348.4405), across KB5066782 (10.0.20348.4294)"},
		},
		{
			name: "a hotpatch of the next quarter beside a baseline built below it",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2025-59502",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
						},
					},
					{
						CVE:     "CVE-2025-24052",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-59505",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5068840"}, FixedBuild: "10.0.20348.4346"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999998",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5068840"}, FixedBuild: "10.0.20348.4346"},
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2025-999999 (Windows Server 2022): hotpatch KB5065306 (10.0.20348.4106) beside KB5068787 (10.0.20348.4405), across KB5066782 (10.0.20348.4294)"},
		},
		{
			name: "a hotpatch listed beside an update built at its build shows nothing in any entry",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2022-21123",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5014677"}, FixedBuild: "10.0.20348.770"},
							{Hotpatch: false, KBIDs: []string{"5014678"}, FixedBuild: "10.0.20348.770"},
						},
					},
					{
						CVE:     "CVE-2022-21845",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5015827"}, FixedBuild: "10.0.20348.825"},
						},
					},
					{
						CVE:     "CVE-2022-999998",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5014677"}, FixedBuild: "10.0.20348.770"},
							{Hotpatch: false, KBIDs: []string{"5015827"}, FixedBuild: "10.0.20348.825"},
						},
					},
					{
						CVE:     "CVE-2022-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5014677"}, FixedBuild: "10.0.20348.770"},
							{Hotpatch: false, KBIDs: []string{"5016627"}, FixedBuild: "10.0.20348.887"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2022-999999 (Windows Server 2022): hotpatch KB5014677 (10.0.20348.770) beside KB5016627 (10.0.20348.887), across KB5015827 (10.0.20348.825)"},
		},
		{
			name: "a baseline listed together with the cumulative update after it",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2025-59502",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
						},
					},
					{
						CVE:     "CVE-2025-24052",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-59505",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5068840"}, FixedBuild: "10.0.20348.4346"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999998",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2025-999999 (Windows Server 2022): hotpatch KB5065306 (10.0.20348.4106) beside KB5068787 (10.0.20348.4405), across KB5066782 (10.0.20348.4294)"},
		},
		{
			name: "a baseline listed together with the cumulative update before it",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2025-59502",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
						},
					},
					{
						CVE:     "CVE-2025-24052",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-59505",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5068840"}, FixedBuild: "10.0.20348.4346"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999998",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2025-999999 (Windows Server 2022): hotpatch KB5065306 (10.0.20348.4106) beside KB5068787 (10.0.20348.4405), across KB5066782 (10.0.20348.4294)"},
		},
		{
			name: "a baseline listed together with the cumulative updates before it and after it",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2025-59502",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
						},
					},
					{
						CVE:     "CVE-2025-24052",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-59505",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5068840"}, FixedBuild: "10.0.20348.4346"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999998",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-999997",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2025-999999 (Windows Server 2022): hotpatch KB5065306 (10.0.20348.4106) beside KB5068787 (10.0.20348.4405), across KB5066782 (10.0.20348.4294)"},
		},
		{
			name: "a baseline listed together with the cumulative update before it, and beside that update's hotpatch",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2025-59502",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
						},
					},
					{
						CVE:     "CVE-2025-24052",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-59505",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5068840"}, FixedBuild: "10.0.20348.4346"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999998",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-999997",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2025-999999 (Windows Server 2022): hotpatch KB5065306 (10.0.20348.4106) beside KB5068787 (10.0.20348.4405), across KB5066782 (10.0.20348.4294)"},
		},
		{
			name: "another document's copy of a CVE counts as another entry",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2025-59502",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
						},
					},
					{
						CVE:     "CVE-2025-24052",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-59505",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5068840"}, FixedBuild: "10.0.20348.4346"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999998",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-59502",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2025-999999 (Windows Server 2022): hotpatch KB5065306 (10.0.20348.4106) beside KB5068787 (10.0.20348.4405), across KB5066782 (10.0.20348.4294)"},
		},
		{
			name: "a hotpatch beside the cumulative update of a later month, across one released with that hotpatch",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2024-43511",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5046696"}, FixedBuild: "10.0.26100.2240"},
							{Hotpatch: false, KBIDs: []string{"5047621"}, FixedBuild: "10.0.26100.2303"},
						},
					},
					{
						CVE:     "CVE-2024-43449",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5046696"}, FixedBuild: "10.0.26100.2240"},
							{Hotpatch: false, KBIDs: []string{"5046617"}, FixedBuild: "10.0.26100.2314"},
						},
					},
				},
				reviewed: nil,
			},
			want: nil,
		},
		{
			name: "an update listed together with the cumulative update of a hotpatch, built above the hotpatch",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2026-103566",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5135659"}, FixedBuild: "10.0.26100.10185"},
							{Hotpatch: false, KBIDs: []string{"5135566"}, FixedBuild: "10.0.26100.10248"},
						},
					},
					{
						CVE:     "CVE-2026-134145",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5135566"}, FixedBuild: "10.0.26100.10248"},
							{Hotpatch: false, KBIDs: []string{"5141820"}, FixedBuild: "10.0.26100.10229"},
						},
					},
				},
				reviewed: nil,
			},
			want: nil,
		},
		{
			name: "updates listed together by different entries make one release",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2026-103566",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5135659"}, FixedBuild: "10.0.26100.10185"},
							{Hotpatch: false, KBIDs: []string{"5135566"}, FixedBuild: "10.0.26100.10248"},
						},
					},
					{
						CVE:     "CVE-2026-134145",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5135566"}, FixedBuild: "10.0.26100.10248"},
							{Hotpatch: false, KBIDs: []string{"5141820"}, FixedBuild: "10.0.26100.10229"},
						},
					},
					{
						CVE:     "CVE-2026-999999",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5999999"}, FixedBuild: "10.0.26100.10240"},
							{Hotpatch: false, KBIDs: []string{"5141820"}, FixedBuild: "10.0.26100.10229"},
						},
					},
				},
				reviewed: nil,
			},
			want: nil,
		},
		{
			name: "an update that the entry itself lists beside the hotpatch does not count between",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2026-999990",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5999990"}, FixedBuild: "10.0.26100.100"},
							{Hotpatch: false, KBIDs: []string{"5999991"}, FixedBuild: "10.0.26100.150"},
						},
					},
					{
						CVE:     "CVE-2026-999991",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5999992"}, FixedBuild: "10.0.26100.200"},
							{Hotpatch: false, KBIDs: []string{"5999993"}, FixedBuild: "10.0.26100.230"},
							{Hotpatch: false, KBIDs: []string{"5999994"}, FixedBuild: "10.0.26100.250"},
						},
					},
					{
						CVE:     "CVE-2026-999992",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5999992"}, FixedBuild: "10.0.26100.200"},
							{Hotpatch: false, KBIDs: []string{"5999993"}, FixedBuild: "10.0.26100.230"},
						},
					},
					{
						CVE:     "CVE-2026-999993",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5999990"}, FixedBuild: "10.0.26100.100"},
							{Hotpatch: false, KBIDs: []string{"5999995"}, FixedBuild: "10.0.26100.300"},
						},
					},
				},
				reviewed: nil,
			},
			want: nil,
		},
		{
			name: "an update of another release listed alone between a hotpatch and its cumulative update",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2026-100223",
						Product: "Windows 11 Version 24H2 for ARM64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5132043"}, FixedBuild: "10.0.26100.9911"},
							{Hotpatch: false, KBIDs: []string{"5132061"}, FixedBuild: "10.0.26100.9974"},
						},
					},
					{
						CVE:     "CVE-2026-124224",
						Product: "Windows 11 Version 24H2 for ARM64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5132043"}, FixedBuild: "10.0.26100.9911"},
							{Hotpatch: false, KBIDs: []string{"5135385"}, FixedBuild: "10.0.26100.9968"},
						},
					},
					{
						CVE:     "CVE-2026-103566",
						Product: "Windows 11 Version 24H2 for ARM64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5135659"}, FixedBuild: "10.0.26100.10185"},
							{Hotpatch: false, KBIDs: []string{"5135566"}, FixedBuild: "10.0.26100.10248"},
						},
					},
					{
						CVE:     "CVE-2026-999999",
						Product: "Windows 11 Version 24H2 for ARM64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5132043"}, FixedBuild: "10.0.26100.9911"},
							{Hotpatch: false, KBIDs: []string{"5135566"}, FixedBuild: "10.0.26100.10248"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2026-999999 (Windows 11 Version 24H2 for ARM64-based Systems): hotpatch KB5132043 (10.0.26100.9911) beside KB5135566 (10.0.26100.10248), across KB5132061 (10.0.26100.9974)"},
		},
		{
			name: "an update of another release listed alone between a hotpatch and its cumulative update, reviewed",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2026-100223",
						Product: "Windows 11 Version 24H2 for ARM64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5132043"}, FixedBuild: "10.0.26100.9911"},
							{Hotpatch: false, KBIDs: []string{"5132061"}, FixedBuild: "10.0.26100.9974"},
						},
					},
					{
						CVE:     "CVE-2026-124224",
						Product: "Windows 11 Version 24H2 for ARM64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5132043"}, FixedBuild: "10.0.26100.9911"},
							{Hotpatch: false, KBIDs: []string{"5135385"}, FixedBuild: "10.0.26100.9968"},
						},
					},
					{
						CVE:     "CVE-2026-103566",
						Product: "Windows 11 Version 24H2 for ARM64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5135659"}, FixedBuild: "10.0.26100.10185"},
							{Hotpatch: false, KBIDs: []string{"5135566"}, FixedBuild: "10.0.26100.10248"},
						},
					},
					{
						CVE:     "CVE-2026-999999",
						Product: "Windows 11 Version 24H2 for ARM64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5132043"}, FixedBuild: "10.0.26100.9911"},
							{Hotpatch: false, KBIDs: []string{"5135566"}, FixedBuild: "10.0.26100.10248"},
						},
					},
				},
				reviewed: map[[2]string]struct{}{{"Windows 11 Version 24H2 for ARM64-based Systems", "5135385"}: {}},
			},
			want: nil,
		},
		{
			name: "a baseline listed for the Server Core installation only is seen for Windows Server too",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2026-23668",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5078737"}, FixedBuild: "10.0.20348.4830"},
							{Hotpatch: false, KBIDs: []string{"5078766"}, FixedBuild: "10.0.20348.4893"},
						},
					},
					{
						CVE:     "CVE-2026-20806",
						Product: "Windows Server 2022 (Server Core installation)",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5082142"}, FixedBuild: "10.0.20348.5020"},
						},
					},
					{
						CVE:     "CVE-2026-21530",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5087424"}, FixedBuild: "10.0.20348.5074"},
							{Hotpatch: false, KBIDs: []string{"5087545"}, FixedBuild: "10.0.20348.5139"},
						},
					},
					{
						CVE:     "CVE-2026-42825",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5078737"}, FixedBuild: "10.0.20348.4830"},
							{Hotpatch: false, KBIDs: []string{"5087545"}, FixedBuild: "10.0.20348.5139"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2026-42825 (Windows Server 2022): hotpatch KB5078737 (10.0.20348.4830) beside KB5087545 (10.0.20348.5139), across KB5082142 (10.0.20348.5020)"},
		},
		{
			name: "an update of another release at the build of the update beside a hotpatch is not shown released with it",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2025-59502",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5065432"}, FixedBuild: "10.0.20348.4171"},
						},
					},
					{
						CVE:     "CVE-2025-999998",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5999999"}, FixedBuild: "10.0.20348.4171"},
						},
					},
					{
						CVE:     "CVE-2025-24052",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5066782"}, FixedBuild: "10.0.20348.4294"},
						},
					},
					{
						CVE:     "CVE-2025-59505",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5068840"}, FixedBuild: "10.0.20348.4346"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
					{
						CVE:     "CVE-2025-999999",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5065306"}, FixedBuild: "10.0.20348.4106"},
							{Hotpatch: false, KBIDs: []string{"5068787"}, FixedBuild: "10.0.20348.4405"},
						},
					},
				},
				reviewed: nil,
			},
			want: []string{"CVE-2025-999999 (Windows Server 2022): hotpatch KB5065306 (10.0.20348.4106) beside KB5068787 (10.0.20348.4405), across KB5999999 (10.0.20348.4171), KB5066782 (10.0.20348.4294)"},
		},
		{
			name: "an update reviewed as no baseline",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2026-23668",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5078737"}, FixedBuild: "10.0.20348.4830"},
							{Hotpatch: false, KBIDs: []string{"5078766"}, FixedBuild: "10.0.20348.4893"},
						},
					},
					{
						CVE:     "CVE-2026-20806",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5082142"}, FixedBuild: "10.0.20348.5020"},
						},
					},
					{
						CVE:     "CVE-2026-21530",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5087424"}, FixedBuild: "10.0.20348.5074"},
							{Hotpatch: false, KBIDs: []string{"5087545"}, FixedBuild: "10.0.20348.5139"},
						},
					},
					{
						CVE:     "CVE-2026-42825",
						Product: "Windows Server 2022",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5078737"}, FixedBuild: "10.0.20348.4830"},
							{Hotpatch: false, KBIDs: []string{"5087545"}, FixedBuild: "10.0.20348.5139"},
						},
					},
				},
				reviewed: map[[2]string]struct{}{{"Windows Server 2022", "5082142"}: {}},
			},
			want: nil,
		},
		{
			name: "an update of another product built between the two",
			args: args{
				entries: []cvrf.HotpatchEntry{
					{
						CVE:     "CVE-2026-42825",
						Product: "Windows Server 2025",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: true, KBIDs: []string{"5087423"}, FixedBuild: "10.0.26100.32772"},
							{Hotpatch: false, KBIDs: []string{"5087539"}, FixedBuild: "10.0.26100.32860"},
						},
					},
					{
						CVE:     "CVE-2026-999999",
						Product: "Windows 11 Version 24H2 for x64-based Systems",
						Fixes: []cvrf.HotpatchFix{
							{Hotpatch: false, KBIDs: []string{"5999999"}, FixedBuild: "10.0.26100.32800"},
						},
					},
				},
				reviewed: nil,
			},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cvrf.CheckHotpatchBaselines(tt.args.entries, tt.args.reviewed)
			if err != nil {
				t.Fatalf("CheckHotpatchBaselines() error = %v", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("CheckHotpatchBaselines() (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestExtract(t *testing.T) {
	tests := []struct {
		name     string
		args     string
		golden   string
		hasError bool
	}{
		{
			name:   "happy",
			args:   "./testdata/fixtures",
			golden: "./testdata/golden",
		},
		{
			name:   "overrideAddProduct for an entry that lists no product, with a Mitigation without ProductID",
			args:   "./testdata/fixtures-override-addproduct-no-products",
			golden: "./testdata/golden-override-addproduct-no-products",
		},
		{
			name:   "overrideAddProduct for a product CVRF lists with a Vendor Fix but not in ProductStatuses",
			args:   "./testdata/fixtures-override-addproduct-vendorfix-unlisted",
			golden: "./testdata/golden-override-addproduct-vendorfix-unlisted",
		},
		{
			name:     "microsoft edge (chromium-based) vendor fix without FixedBuild",
			args:     "./testdata/fixtures-edge-missing-fixedbuild",
			hasError: true,
		},
		{
			name:     "microsoft edge (chromium-based) listed without a vendor fix",
			args:     "./testdata/fixtures-edge-fallback-missing-fixedbuild",
			hasError: true,
		},
		{
			name:     "microsoft edge (chromium-based) listed under several ids, none with a vendor fix",
			args:     "./testdata/fixtures-edge-fallback-duplicate-ids-missing-fixedbuild",
			hasError: true,
		},
		{
			name:     "hotpatch fixed builds from different servicing branches",
			args:     "./testdata/fixtures-hotpatch-branch-mismatch",
			hasError: true,
		},
		{
			name:     "hotpatch product listing more than two KBs without review",
			args:     "./testdata/fixtures-hotpatch-unreviewed",
			hasError: true,
		},
		{
			name:     "overrideExcludeVendorFix excluding every Vendor Fix of a product",
			args:     "./testdata/fixtures-hotpatch-all-excluded",
			hasError: true,
		},
		{
			name:     "hotpatch product with a Vendor Fix without FixedBuild",
			args:     "./testdata/fixtures-hotpatch-missing-fixedbuild",
			hasError: true,
		},
		{
			name:     "hotpatch product with a Vendor Fix without KB ID",
			args:     "./testdata/fixtures-hotpatch-missing-kb",
			hasError: true,
		},
		{
			name:     "hotpatch as the only fix, without an overrideAddVendorFix",
			args:     "./testdata/fixtures-hotpatch-only-fix",
			hasError: true,
		},
		{
			name:     "hotpatch listed beside a cumulative update released after the next baseline",
			args:     "./testdata/fixtures-hotpatch-across-baseline",
			hasError: true,
		},
		{
			name:     "overrideAddVendorFix for a product CVRF does not list",
			args:     "./testdata/fixtures-vendorfix-addition-unlisted",
			hasError: true,
		},
		{
			name:     "Vendor Fix for an entry that requires no customer action",
			args:     "./testdata/fixtures-no-customer-action-vendor-fix",
			hasError: true,
		},
		{
			name:     "an override that no longer takes effect, after Microsoft corrected the FixedBuild",
			args:     "./testdata/fixtures-override-unused",
			hasError: true,
		},
		{
			name:     "an overrideAddVendorFix that no longer takes effect, after Microsoft listed the same fix",
			args:     "./testdata/fixtures-override-unused-addvendorfix",
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			err := cvrf.Extract(tt.args, cvrf.WithDir(dir))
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

// CVRF can list both names for SQL Server 2022 GDR while attaching the Vendor
// Fix to only one product ID. The other ID must not make a patched host match.
func TestExtractSQLServerGDRAliasCoverage(t *testing.T) {
	const (
		filename   = "CVE-2026-134095.json"
		product    = "Microsoft SQL Server 2022 for x64-based Systems (GDR)"
		fixedBuild = "16.0.1230.4"
	)
	b, err := os.ReadFile(filepath.Join("testdata", "fixtures", "2026-Dec", "2026", filename))
	if err != nil {
		t.Fatal(err)
	}
	for _, fixedID := range []string{"12147", "12147-22047"} {
		t.Run(fixedID, func(t *testing.T) {
			var raw fetchcvrf.CVRF
			if err := json.Unmarshal(b, &raw); err != nil {
				t.Fatal(err)
			}
			remediations := raw.Vulnerability[0].Remediations.Remediation
			found := false
			for i, r := range remediations {
				if r.Type == "Vendor Fix" && r.Description == "5136059" {
					remediations[i].ProductID = []string{fixedID}
					found = true
					break
				}
			}
			if !found {
				t.Fatal("fixture does not list the SQL Server GDR fix")
			}
			input, err := json.Marshal(raw)
			if err != nil {
				t.Fatal(err)
			}
			in, out := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(in, filename), input, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := cvrf.Extract(in, cvrf.WithDir(out)); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(filepath.Join(out, "data", "CVE", "2026", filename))
			if err != nil {
				t.Fatal(err)
			}
			var data dataTypes.Data
			if err := json.Unmarshal(got, &data); err != nil {
				t.Fatal(err)
			}
			for _, tt := range []struct {
				version  string
				affected bool
			}{
				{version: "16.0.1220.3", affected: true},
				{version: fixedBuild, affected: false},
			} {
				query := criterionTypes.Query{Version: []vcTypes.Query{{Binary: &vcTypes.QueryBinary{
					Family: ecosystemTypes.EcosystemTypeMicrosoft, Name: product, Version: tt.version,
				}}}}
				affected := false
				for _, detection := range data.Detections {
					for _, condition := range detection.Conditions {
						filtered, err := condition.Accept(query)
						if err != nil {
							t.Fatal(err)
						}
						match, err := filtered.Affected()
						if err != nil {
							t.Fatal(err)
						}
						affected = affected || match
					}
				}
				if affected != tt.affected {
					t.Errorf("SQL Server GDR %s affected = %t, want %t", tt.version, affected, tt.affected)
				}
			}
		})
	}
}
