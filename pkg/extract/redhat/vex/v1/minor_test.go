package v1_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	v1 "github.com/MaineK00n/vuls-data-update/pkg/extract/redhat/vex/v1"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	vcTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	rangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	vcPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	vcBinaryPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/binary"
	vcSourcePackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/source"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
)

// fixed returns the criterion of a binary package fixed at fixed, with the
// ranges given, or (-inf, fixed) without.
func fixed(name string, arches []string, fixed string, ranges ...rangeTypes.Range) criterionTypes.Criterion {
	if len(ranges) == 0 {
		ranges = []rangeTypes.Range{{LessThan: fixed}}
	}
	return criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeVersion,
		Version: &vcTypes.Criterion{
			Vulnerable: true,
			FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
			Package: vcPackageTypes.Package{
				Type:   vcPackageTypes.PackageTypeBinary,
				Binary: &vcBinaryPackageTypes.Package{Name: name, Architectures: arches},
			},
			Affected: &affectedTypes.Affected{
				Type:  rangeTypes.RangeTypeRPM,
				Range: ranges,
				Fixed: []string{fixed},
			},
		},
	}
}

// condition returns a condition with the criterions in a criteria of their
// own, as the extractor builds one per CPE.
func condition(tag string, cns ...criterionTypes.Criterion) conditionTypes.Condition {
	return conditionTypes.Condition{
		Criteria: criteriaTypes.Criteria{
			Operator: criteriaTypes.CriteriaOperatorTypeOR,
			Criterias: []criteriaTypes.Criteria{{
				Operator:   criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: cns,
			}},
		},
		Tag: segmentTypes.DetectionTag(tag),
	}
}

func TestExcludeOwnFixes(t *testing.T) {
	type args struct {
		major   string
		conds   []conditionTypes.Condition
		kernels []string
	}
	tests := []struct {
		name string
		args args
		want []conditionTypes.Condition
	}{
		{
			name: "fixed in a z-stream of an older minor",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.8", fixed("curl", []string{"x86_64"}, "0:7.76.1-40.el9_8.8")),
					condition("9.9", fixed("curl", []string{"x86_64"}, "0:7.76.1-44.el9_9.1")),
				},
			},
			want: []conditionTypes.Condition{
				condition("9.8", fixed("curl", []string{"x86_64"}, "0:7.76.1-40.el9_8.8")),
				condition("9.9", fixed("curl", []string{"x86_64"}, "0:7.76.1-44.el9_9.1",
					rangeTypes.Range{LessThan: "0:7.76.1-40.el9_8.8"},
					rangeTypes.Range{GreaterEqual: "0:7.76.1-40.el9_9", LessThan: "0:7.76.1-44.el9_9.1"},
				)),
			},
		},
		{
			name: "a newer minor made from a lower release",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.4", fixed("libxml2", []string{"x86_64"}, "0:2.9.13-9.el9_4")),
					condition("9.5", fixed("libxml2", []string{"x86_64"}, "0:2.9.13-6.el9_5.2")),
				},
			},
			want: []conditionTypes.Condition{
				condition("9.4", fixed("libxml2", []string{"x86_64"}, "0:2.9.13-9.el9_4",
					rangeTypes.Range{LessThan: "0:2.9.13-6.el9_5.2"},
					rangeTypes.Range{GreaterEqual: "0:2.9.13-6.el9_6", LessThan: "0:2.9.13-9.el9_4"},
				)),
				condition("9.5", fixed("libxml2", []string{"x86_64"}, "0:2.9.13-6.el9_5.2")),
			},
		},
		{
			name: "one release in several minors: holes touching are merged, and one reaching the fix ends the range",
			args: args{
				major: "8",
				conds: []conditionTypes.Condition{
					condition("8.1", fixed("firefox", []string{"x86_64"}, "0:115.5.0-1.el8_1")),
					condition("8.2", fixed("firefox", []string{"x86_64"}, "0:115.5.0-1.el8_2")),
					condition("8.4", fixed("firefox", []string{"x86_64"}, "0:115.5.0-1.el8_4")),
				},
			},
			want: []conditionTypes.Condition{
				condition("8.1", fixed("firefox", []string{"x86_64"}, "0:115.5.0-1.el8_1")),
				condition("8.2", fixed("firefox", []string{"x86_64"}, "0:115.5.0-1.el8_2",
					rangeTypes.Range{LessThan: "0:115.5.0-1.el8_1"},
				)),
				condition("8.4", fixed("firefox", []string{"x86_64"}, "0:115.5.0-1.el8_4",
					rangeTypes.Range{LessThan: "0:115.5.0-1.el8_1"},
					rangeTypes.Range{GreaterEqual: "0:115.5.0-1.el8_3", LessThan: "0:115.5.0-1.el8_4"},
				)),
			},
		},
		{
			name: "an architecture an older minor has no fix for",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.8", fixed("curl", []string{"x86_64"}, "0:7.76.1-40.el9_8.8")),
					condition("9.9", fixed("curl", []string{"aarch64", "x86_64"}, "0:7.76.1-44.el9_9.1")),
				},
			},
			want: []conditionTypes.Condition{
				condition("9.8", fixed("curl", []string{"x86_64"}, "0:7.76.1-40.el9_8.8")),
				condition("9.9",
					fixed("curl", []string{"aarch64"}, "0:7.76.1-44.el9_9.1"),
					fixed("curl", []string{"x86_64"}, "0:7.76.1-44.el9_9.1",
						rangeTypes.Range{LessThan: "0:7.76.1-40.el9_8.8"},
						rangeTypes.Range{GreaterEqual: "0:7.76.1-40.el9_9", LessThan: "0:7.76.1-44.el9_9.1"},
					),
				),
			},
		},
		{
			name: "kernel builds, bpftool with a version of its own, and another package of the advisory",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.6",
						fixed("kernel", []string{"x86_64"}, "0:5.14.0-570.119.1.el9_6"),
						fixed("bpftool", []string{"x86_64"}, "0:7.5.0-570.119.1.el9_6"),
					),
					condition("9.7",
						fixed("kernel", []string{"x86_64"}, "0:5.14.0-611.49.1.el9_7"),
						fixed("bpftool", []string{"x86_64"}, "0:7.6.0-611.49.1.el9_7"),
						fixed("linux-firmware", []string{"noarch"}, "0:20250812-151.el9_7"),
					),
				},
				kernels: []string{"570.119.1.el9_6", "611.49.1.el9_7"},
			},
			want: []conditionTypes.Condition{
				condition("9.6",
					fixed("kernel", []string{"x86_64"}, "0:5.14.0-570.119.1.el9_6"),
					fixed("bpftool", []string{"x86_64"}, "0:7.5.0-570.119.1.el9_6"),
				),
				condition("9.7",
					fixed("kernel", []string{"x86_64"}, "0:5.14.0-611.49.1.el9_7",
						rangeTypes.Range{LessThan: "0:5.14.0-570.119.1.el9_6"},
						rangeTypes.Range{GreaterEqual: "0:5.14.0-571.el9", LessThan: "0:5.14.0-611.49.1.el9_7"},
					),
					fixed("bpftool", []string{"x86_64"}, "0:7.6.0-611.49.1.el9_7",
						rangeTypes.Range{LessThan: "0:7.5.0-570.119.1.el9_6"},
						rangeTypes.Range{GreaterEqual: "0:7.5.0-571.el9", LessThan: "0:7.6.0-611.49.1.el9_7"},
					),
					fixed("linux-firmware", []string{"noarch"}, "0:20250812-151.el9_7"),
				),
			},
		},
		{
			name: "a kernel build its source package is not known for is taken by its dist tag",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.6", fixed("kernel", []string{"x86_64"}, "0:5.14.0-570.119.1.el9_6")),
					condition("9.7", fixed("kernel", []string{"x86_64"}, "0:5.14.0-611.49.1.el9_7")),
				},
			},
			want: []conditionTypes.Condition{
				condition("9.6", fixed("kernel", []string{"x86_64"}, "0:5.14.0-570.119.1.el9_6")),
				condition("9.7", fixed("kernel", []string{"x86_64"}, "0:5.14.0-611.49.1.el9_7",
					rangeTypes.Range{LessThan: "0:5.14.0-570.119.1.el9_6"},
					rangeTypes.Range{GreaterEqual: "0:5.14.0-570.119.1.el9_7", LessThan: "0:5.14.0-611.49.1.el9_7"},
				)),
			},
		},
		{
			name: "kernel builds of RHEL 7, with no minor in the dist tag",
			args: args{
				major: "7",
				conds: []conditionTypes.Condition{
					condition("7.8", fixed("kernel", []string{"x86_64"}, "0:3.10.0-1127.19.1.el7")),
					condition("7.9", fixed("kernel", []string{"x86_64"}, "0:3.10.0-1160.119.1.el7")),
				},
				kernels: []string{"1127.19.1.el7", "1160.119.1.el7"},
			},
			want: []conditionTypes.Condition{
				condition("7.8", fixed("kernel", []string{"x86_64"}, "0:3.10.0-1127.19.1.el7")),
				condition("7.9", fixed("kernel", []string{"x86_64"}, "0:3.10.0-1160.119.1.el7",
					rangeTypes.Range{LessThan: "0:3.10.0-1127.19.1.el7"},
					rangeTypes.Range{GreaterEqual: "0:3.10.0-1128.el7", LessThan: "0:3.10.0-1160.119.1.el7"},
				)),
			},
		},
		{
			name: "a GA build gets holes, but gives none",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.8",
						fixed("a", []string{"x86_64"}, "0:1.0-3.el9_8.1"),
						fixed("b", []string{"x86_64"}, "0:2.0-3.el9"),
					),
					condition("9.9",
						fixed("a", []string{"x86_64"}, "0:1.0-5.el9"),
						fixed("b", []string{"x86_64"}, "0:2.0-5.el9_9.1"),
					),
				},
			},
			want: []conditionTypes.Condition{
				condition("9.8",
					fixed("a", []string{"x86_64"}, "0:1.0-3.el9_8.1"),
					fixed("b", []string{"x86_64"}, "0:2.0-3.el9"),
				),
				condition("9.9",
					fixed("a", []string{"x86_64"}, "0:1.0-5.el9",
						rangeTypes.Range{LessThan: "0:1.0-3.el9_8.1"},
						rangeTypes.Range{GreaterEqual: "0:1.0-3.el9_9", LessThan: "0:1.0-5.el9"},
					),
					fixed("b", []string{"x86_64"}, "0:2.0-5.el9_9.1"),
				),
			},
		},
		{
			name: "a minor's own fix is its greatest, and its builds from another release are left",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.8-1", fixed("a", []string{"x86_64"}, "0:1.0-3.el9_8.1")),
					condition("9.8-2", fixed("a", []string{"x86_64"}, "0:1.0-4.el9_8.1")),
					condition("9.9", fixed("a", []string{"x86_64"}, "0:1.0-6.el9_9.1")),
				},
			},
			want: []conditionTypes.Condition{
				condition("9.8-1", fixed("a", []string{"x86_64"}, "0:1.0-3.el9_8.1")),
				condition("9.8-2", fixed("a", []string{"x86_64"}, "0:1.0-4.el9_8.1")),
				condition("9.9", fixed("a", []string{"x86_64"}, "0:1.0-6.el9_9.1",
					rangeTypes.Range{LessThan: "0:1.0-4.el9_8.1"},
					rangeTypes.Range{GreaterEqual: "0:1.0-4.el9_9", LessThan: "0:1.0-6.el9_9.1"},
				)),
			},
		},
		{
			name: "versions vuls does not compare with the major's give and get no holes",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.6",
						fixed("nodejs:20::nodejs", []string{"x86_64"}, "1:20.19.2-1.module+el9.6.0+40000+aaaaaaaa"),
						fixed("c", []string{"x86_64"}, "0:1.0-1.el8_6"),
					),
					condition("9.8",
						fixed("nodejs:20::nodejs", []string{"x86_64"}, "1:20.19.5-1.module+el9.8.0+40345+bbbbbbbb"),
						fixed("c", []string{"x86_64"}, "0:1.0-2.el9_8.1"),
						fixed("d", []string{"x86_64"}, "0:1.0-1.el8_8"),
					),
					condition("9.9", fixed("d", []string{"x86_64"}, "0:1.0-1.el9_9.1")),
				},
			},
			want: []conditionTypes.Condition{
				condition("9.6",
					fixed("nodejs:20::nodejs", []string{"x86_64"}, "1:20.19.2-1.module+el9.6.0+40000+aaaaaaaa"),
					fixed("c", []string{"x86_64"}, "0:1.0-1.el8_6"),
				),
				condition("9.8",
					fixed("nodejs:20::nodejs", []string{"x86_64"}, "1:20.19.5-1.module+el9.8.0+40345+bbbbbbbb"),
					fixed("c", []string{"x86_64"}, "0:1.0-2.el9_8.1"),
					fixed("d", []string{"x86_64"}, "0:1.0-1.el8_8"),
				),
				condition("9.9", fixed("d", []string{"x86_64"}, "0:1.0-1.el9_9.1")),
			},
		},
		{
			name: "criterions other than a fixed binary package with (-inf, fixed) are left",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.8", fixed("curl", []string{"x86_64"}, "0:7.76.1-40.el9_8.8")),
					condition("9.9",
						fixed("curl", []string{"x86_64"}, "0:7.76.1-44.el9_9.1"),
						fixed("curl", []string{"x86_64"}, "0:7.76.1-44.el9_9.1",
							rangeTypes.Range{LessThan: "0:7.76.1-44.el9_9.1"},
							rangeTypes.Range{LessThan: "0:7.76.1-45.el9_9.1"},
						),
						criterionTypes.Criterion{
							Type: criterionTypes.CriterionTypeVersion,
							Version: &vcTypes.Criterion{
								FixStatus: &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
								Package: vcPackageTypes.Package{
									Type:   vcPackageTypes.PackageTypeBinary,
									Binary: &vcBinaryPackageTypes.Package{Name: "curl", Architectures: []string{"x86_64"}},
								},
								Affected: &affectedTypes.Affected{
									Type:  rangeTypes.RangeTypeRPM,
									Range: []rangeTypes.Range{{LessThan: "0:7.76.1-44.el9_9.1"}},
									Fixed: []string{"0:7.76.1-44.el9_9.1"},
								},
							},
						},
						criterionTypes.Criterion{
							Type: criterionTypes.CriterionTypeVersion,
							Version: &vcTypes.Criterion{
								Vulnerable: true,
								FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
								Package: vcPackageTypes.Package{
									Type:   vcPackageTypes.PackageTypeBinary,
									Binary: &vcBinaryPackageTypes.Package{Name: "curl", Architectures: []string{"x86_64"}},
								},
								Affected: &affectedTypes.Affected{
									Type:  rangeTypes.RangeTypeRPMVersionOnly,
									Range: []rangeTypes.Range{{LessThan: "0:7.76.1-44.el9_9.1"}},
									Fixed: []string{"0:7.76.1-44.el9_9.1"},
								},
							},
						},
						criterionTypes.Criterion{
							Type: criterionTypes.CriterionTypeVersion,
							Version: &vcTypes.Criterion{
								Vulnerable: true,
								FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnfixed, Vendor: "Affected"},
								Package: vcPackageTypes.Package{
									Type:   vcPackageTypes.PackageTypeBinary,
									Binary: &vcBinaryPackageTypes.Package{Name: "curl", Architectures: []string{"x86_64"}},
								},
							},
						},
						criterionTypes.Criterion{
							Type: criterionTypes.CriterionTypeVersion,
							Version: &vcTypes.Criterion{
								Vulnerable: true,
								FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnfixed, Vendor: "Affected"},
								Package: vcPackageTypes.Package{
									Type:   vcPackageTypes.PackageTypeBinary,
									Binary: &vcBinaryPackageTypes.Package{Name: "curl", Architectures: []string{"x86_64"}},
								},
								Affected: &affectedTypes.Affected{
									Type:  rangeTypes.RangeTypeRPM,
									Range: []rangeTypes.Range{{LessThan: "0:7.76.1-44.el9_9.1"}},
									Fixed: []string{"0:7.76.1-44.el9_9.1"},
								},
							},
						},
						criterionTypes.Criterion{
							Type: criterionTypes.CriterionTypeVersion,
							Version: &vcTypes.Criterion{
								Vulnerable: true,
								FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
								Package: vcPackageTypes.Package{
									Type:   vcPackageTypes.PackageTypeSource,
									Source: &vcSourcePackageTypes.Package{Name: "curl"},
								},
								Affected: &affectedTypes.Affected{
									Type:      rangeTypes.RangeTypeUnconverted,
									Published: &affectedTypes.Published{Fixed: "0:7.76.1-44.el9_9.1"},
								},
							},
						},
					),
				},
			},
			want: []conditionTypes.Condition{
				condition("9.8", fixed("curl", []string{"x86_64"}, "0:7.76.1-40.el9_8.8")),
				condition("9.9",
					fixed("curl", []string{"x86_64"}, "0:7.76.1-44.el9_9.1",
						rangeTypes.Range{LessThan: "0:7.76.1-40.el9_8.8"},
						rangeTypes.Range{GreaterEqual: "0:7.76.1-40.el9_9", LessThan: "0:7.76.1-44.el9_9.1"},
					),
					fixed("curl", []string{"x86_64"}, "0:7.76.1-44.el9_9.1",
						rangeTypes.Range{LessThan: "0:7.76.1-44.el9_9.1"},
						rangeTypes.Range{LessThan: "0:7.76.1-45.el9_9.1"},
					),
					criterionTypes.Criterion{
						Type: criterionTypes.CriterionTypeVersion,
						Version: &vcTypes.Criterion{
							FixStatus: &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
							Package: vcPackageTypes.Package{
								Type:   vcPackageTypes.PackageTypeBinary,
								Binary: &vcBinaryPackageTypes.Package{Name: "curl", Architectures: []string{"x86_64"}},
							},
							Affected: &affectedTypes.Affected{
								Type:  rangeTypes.RangeTypeRPM,
								Range: []rangeTypes.Range{{LessThan: "0:7.76.1-44.el9_9.1"}},
								Fixed: []string{"0:7.76.1-44.el9_9.1"},
							},
						},
					},
					criterionTypes.Criterion{
						Type: criterionTypes.CriterionTypeVersion,
						Version: &vcTypes.Criterion{
							Vulnerable: true,
							FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
							Package: vcPackageTypes.Package{
								Type:   vcPackageTypes.PackageTypeBinary,
								Binary: &vcBinaryPackageTypes.Package{Name: "curl", Architectures: []string{"x86_64"}},
							},
							Affected: &affectedTypes.Affected{
								Type:  rangeTypes.RangeTypeRPMVersionOnly,
								Range: []rangeTypes.Range{{LessThan: "0:7.76.1-44.el9_9.1"}},
								Fixed: []string{"0:7.76.1-44.el9_9.1"},
							},
						},
					},
					criterionTypes.Criterion{
						Type: criterionTypes.CriterionTypeVersion,
						Version: &vcTypes.Criterion{
							Vulnerable: true,
							FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnfixed, Vendor: "Affected"},
							Package: vcPackageTypes.Package{
								Type:   vcPackageTypes.PackageTypeBinary,
								Binary: &vcBinaryPackageTypes.Package{Name: "curl", Architectures: []string{"x86_64"}},
							},
						},
					},
					criterionTypes.Criterion{
						Type: criterionTypes.CriterionTypeVersion,
						Version: &vcTypes.Criterion{
							Vulnerable: true,
							FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnfixed, Vendor: "Affected"},
							Package: vcPackageTypes.Package{
								Type:   vcPackageTypes.PackageTypeBinary,
								Binary: &vcBinaryPackageTypes.Package{Name: "curl", Architectures: []string{"x86_64"}},
							},
							Affected: &affectedTypes.Affected{
								Type:  rangeTypes.RangeTypeRPM,
								Range: []rangeTypes.Range{{LessThan: "0:7.76.1-44.el9_9.1"}},
								Fixed: []string{"0:7.76.1-44.el9_9.1"},
							},
						},
					},
					criterionTypes.Criterion{
						Type: criterionTypes.CriterionTypeVersion,
						Version: &vcTypes.Criterion{
							Vulnerable: true,
							FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
							Package: vcPackageTypes.Package{
								Type:   vcPackageTypes.PackageTypeSource,
								Source: &vcSourcePackageTypes.Package{Name: "curl"},
							},
							Affected: &affectedTypes.Affected{
								Type:      rangeTypes.RangeTypeUnconverted,
								Published: &affectedTypes.Published{Fixed: "0:7.76.1-44.el9_9.1"},
							},
						},
					},
				),
			},
		},
		{
			name: "epochs, the same and differing",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.7",
						fixed("openssl", []string{"x86_64"}, "1:3.5.1-7.el9_7"),
						fixed("b", []string{"x86_64"}, "0:2.0-1.el9_7.1"),
					),
					condition("9.8",
						fixed("openssl", []string{"x86_64"}, "1:3.5.9-1.el9_8.1"),
						fixed("b", []string{"x86_64"}, "1:1.0-1.el9_8.1"),
					),
				},
			},
			want: []conditionTypes.Condition{
				condition("9.7",
					fixed("openssl", []string{"x86_64"}, "1:3.5.1-7.el9_7"),
					fixed("b", []string{"x86_64"}, "0:2.0-1.el9_7.1"),
				),
				condition("9.8",
					fixed("openssl", []string{"x86_64"}, "1:3.5.9-1.el9_8.1",
						rangeTypes.Range{LessThan: "1:3.5.1-7.el9_7"},
						rangeTypes.Range{GreaterEqual: "1:3.5.1-7.el9_8", LessThan: "1:3.5.9-1.el9_8.1"},
					),
					fixed("b", []string{"x86_64"}, "1:1.0-1.el9_8.1",
						rangeTypes.Range{LessThan: "0:2.0-1.el9_7.1"},
						rangeTypes.Range{GreaterEqual: "0:2.0-1.el9_8", LessThan: "1:1.0-1.el9_8.1"},
					),
				),
			},
		},
		{
			name: "two-digit minors",
			args: args{
				major: "8",
				conds: []conditionTypes.Condition{
					condition("8.9", fixed("a", []string{"x86_64"}, "0:1.0-1.el8_9.1")),
					condition("8.10", fixed("a", []string{"x86_64"}, "0:1.0-1.el8_10.2")),
					condition("ga", fixed("a", []string{"x86_64"}, "0:1.0-3.el8")),
				},
			},
			want: []conditionTypes.Condition{
				condition("8.9", fixed("a", []string{"x86_64"}, "0:1.0-1.el8_9.1")),
				condition("8.10", fixed("a", []string{"x86_64"}, "0:1.0-1.el8_10.2",
					rangeTypes.Range{LessThan: "0:1.0-1.el8_9.1"},
					rangeTypes.Range{GreaterEqual: "0:1.0-1.el8_10", LessThan: "0:1.0-1.el8_10.2"},
				)),
				condition("ga", fixed("a", []string{"x86_64"}, "0:1.0-3.el8",
					rangeTypes.Range{LessThan: "0:1.0-1.el8_9.1"},
					rangeTypes.Range{GreaterEqual: "0:1.0-1.el8_10", LessThan: "0:1.0-1.el8_10.2"},
					rangeTypes.Range{GreaterEqual: "0:1.0-1.el8_11", LessThan: "0:1.0-3.el8"},
				)),
			},
		},
		{
			name: "a kernel hole ending at a GA kernel's fix",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.6", fixed("kernel", []string{"x86_64"}, "0:5.14.0-570.119.1.el9_6")),
					condition("ga", fixed("kernel", []string{"x86_64"}, "0:5.14.0-571.el9")),
				},
				kernels: []string{"570.119.1.el9_6", "571.el9"},
			},
			want: []conditionTypes.Condition{
				condition("9.6", fixed("kernel", []string{"x86_64"}, "0:5.14.0-570.119.1.el9_6")),
				condition("ga", fixed("kernel", []string{"x86_64"}, "0:5.14.0-571.el9",
					rangeTypes.Range{LessThan: "0:5.14.0-570.119.1.el9_6"},
				)),
			},
		},
		{
			name: "kernel-rt builds of RHEL 8",
			args: args{
				major: "8",
				conds: []conditionTypes.Condition{
					condition("8.8", fixed("kernel-rt", []string{"x86_64"}, "0:4.18.0-477.27.1.rt7.290.el8_8")),
					condition("8.10", fixed("kernel-rt", []string{"x86_64"}, "0:4.18.0-553.5.1.rt7.346.el8_10")),
				},
				kernels: []string{"477.27.1.rt7.290.el8_8", "553.5.1.rt7.346.el8_10"},
			},
			want: []conditionTypes.Condition{
				condition("8.8", fixed("kernel-rt", []string{"x86_64"}, "0:4.18.0-477.27.1.rt7.290.el8_8")),
				condition("8.10", fixed("kernel-rt", []string{"x86_64"}, "0:4.18.0-553.5.1.rt7.346.el8_10",
					rangeTypes.Range{LessThan: "0:4.18.0-477.27.1.rt7.290.el8_8"},
					rangeTypes.Range{GreaterEqual: "0:4.18.0-478.el8", LessThan: "0:4.18.0-553.5.1.rt7.346.el8_10"},
				)),
			},
		},
		{
			name: "criterions nested deeper",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.8", fixed("curl", []string{"x86_64"}, "0:7.76.1-40.el9_8.8")),
					{
						Criteria: criteriaTypes.Criteria{
							Operator: criteriaTypes.CriteriaOperatorTypeOR,
							Criterias: []criteriaTypes.Criteria{{
								Operator: criteriaTypes.CriteriaOperatorTypeOR,
								Criterias: []criteriaTypes.Criteria{{
									Operator:     criteriaTypes.CriteriaOperatorTypeOR,
									Criterions:   []criterionTypes.Criterion{fixed("curl", []string{"x86_64"}, "0:7.76.1-44.el9_9.1")},
									Repositories: []string{"rhel-9-for-x86_64-baseos-rpms"},
								}},
							}},
						},
						Tag: "9.9",
					},
				},
			},
			want: []conditionTypes.Condition{
				condition("9.8", fixed("curl", []string{"x86_64"}, "0:7.76.1-40.el9_8.8")),
				{
					Criteria: criteriaTypes.Criteria{
						Operator: criteriaTypes.CriteriaOperatorTypeOR,
						Criterias: []criteriaTypes.Criteria{{
							Operator: criteriaTypes.CriteriaOperatorTypeOR,
							Criterias: []criteriaTypes.Criteria{{
								Operator: criteriaTypes.CriteriaOperatorTypeOR,
								Criterions: []criterionTypes.Criterion{fixed("curl", []string{"x86_64"}, "0:7.76.1-44.el9_9.1",
									rangeTypes.Range{LessThan: "0:7.76.1-40.el9_8.8"},
									rangeTypes.Range{GreaterEqual: "0:7.76.1-40.el9_9", LessThan: "0:7.76.1-44.el9_9.1"},
								)},
								Repositories: []string{"rhel-9-for-x86_64-baseos-rpms"},
							}},
						}},
					},
					Tag: "9.9",
				},
			},
		},
		{
			name: "fixes of a minor equal in rpm but not as strings: the greatest string, whatever the order",
			args: args{
				major: "9",
				conds: []conditionTypes.Condition{
					condition("9.4-a", fixed("a", []string{"x86_64"}, "0:1.0-1.el9_4")),
					condition("9.4-b", fixed("a", []string{"x86_64"}, "0:1.00-1.el9_4")),
					condition("9.5", fixed("a", []string{"x86_64"}, "0:1.0-2.el9_5.1")),
				},
			},
			want: []conditionTypes.Condition{
				condition("9.4-a", fixed("a", []string{"x86_64"}, "0:1.0-1.el9_4")),
				condition("9.4-b", fixed("a", []string{"x86_64"}, "0:1.00-1.el9_4")),
				condition("9.5", fixed("a", []string{"x86_64"}, "0:1.0-2.el9_5.1",
					rangeTypes.Range{LessThan: "0:1.00-1.el9_4"},
					rangeTypes.Range{GreaterEqual: "0:1.00-1.el9_5", LessThan: "0:1.0-2.el9_5.1"},
				)),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := v1.ExcludeOwnFixes(tt.args.major, tt.args.conds, tt.args.kernels); err != nil {
				t.Fatalf("ExcludeOwnFixes() error = %v", err)
			}
			if diff := cmp.Diff(tt.want, tt.args.conds); diff != "" {
				t.Errorf("ExcludeOwnFixes() (-expected +got):\n%s", diff)
			}
		})
	}
}
