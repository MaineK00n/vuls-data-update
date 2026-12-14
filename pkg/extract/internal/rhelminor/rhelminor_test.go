package rhelminor_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/internal/rhelminor"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
)

func TestMinorOf(t *testing.T) {
	tests := []struct {
		name   string
		args   string
		want   int
		wantOK bool
	}{
		{name: "update", args: "687.59.1.el9_8", want: 687, wantOK: true},
		{name: "first build of a minor", args: "553.el8_10", want: 553, wantOK: true},
		{name: "kernel-rt", args: "553.5.1.rt7.346.el8_10", want: 553, wantOK: true},
		{name: "no dot", args: "687", want: 687, wantOK: true},
		{name: "not a number", args: "rc1.el9", wantOK: false},
		{name: "sign", args: "+687.el9", wantOK: false},
		{name: "overflow", args: "99999999999999999999.el9", wantOK: false},
		{name: "empty", args: "", wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := rhelminor.MinorOf(tt.args)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("MinorOf() = (%d, %t), want (%d, %t)", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestLineage(t *testing.T) {
	type want struct {
		minor int
		end   string
		ok    bool
	}
	tests := []struct {
		name string
		args rhelminor.Build
		want want
	}{
		{
			name: "kernel build",
			args: rhelminor.Build{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "687.59.1.el9_8", Kernel: true},
			want: want{minor: 687, end: "0:5.14.0-688", ok: true},
		},
		{
			name: "bpftool, a kernel build with a version of its own",
			args: rhelminor.Build{Name: "bpftool", Arch: "x86_64", Epoch: "0", Version: "7.6.0", Release: "687.59.1.el9_8", Kernel: true},
			want: want{minor: 687, end: "0:7.6.0-688", ok: true},
		},
		{
			name: "kernel build with no number first",
			args: rhelminor.Build{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "rc1.el9", Kernel: true},
		},
		{
			name: "update of another package",
			args: rhelminor.Build{Name: "curl", Arch: "x86_64", Epoch: "0", Version: "7.76.1", Release: "40.el9_8.8"},
			want: want{minor: 8, end: "0:7.76.1-40.el9_9", ok: true},
		},
		{
			name: "update with no number after the dist tag",
			args: rhelminor.Build{Name: "libxml2", Arch: "x86_64", Epoch: "0", Version: "2.9.13", Release: "9.el9_4"},
			want: want{minor: 4, end: "0:2.9.13-9.el9_5", ok: true},
		},
		{
			name: "update of a two-digit minor, from a release of several components",
			args: rhelminor.Build{Name: "a", Arch: "x86_64", Epoch: "1", Version: "1.0", Release: "15.1.el8_10.2"},
			want: want{minor: 10, end: "1:1.0-15.1.el8_11", ok: true},
		},
		{
			name: "update with more after the dist tag",
			args: rhelminor.Build{Name: "a", Arch: "x86_64", Epoch: "0", Version: "1.0", Release: "1.el9_5.rocky.0.1"},
			want: want{minor: 5, end: "0:1.0-1.el9_6", ok: true},
		},
		{
			name: "GA build",
			args: rhelminor.Build{Name: "curl", Arch: "x86_64", Epoch: "0", Version: "7.76.1", Release: "44.el9"},
		},
		{
			name: "kernel build taken as another package",
			args: rhelminor.Build{Name: "kernel", Arch: "x86_64", Epoch: "0", Version: "5.14.0", Release: "687.59.1.el9_8"},
			want: want{minor: 8, end: "0:5.14.0-687.59.1.el9_9", ok: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			minor, end, ok := rhelminor.Lineage(tt.args)
			if got := (want{minor: minor, end: end, ok: ok}); got != tt.want {
				t.Errorf("Lineage() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestMergeHoles(t *testing.T) {
	type args struct {
		family ecosystemTypes.Ecosystem
		holes  [][2]string
	}
	tests := []struct {
		name    string
		args    args
		want    [][2]string
		wantErr bool
	}{
		{
			name: "apart, in the order of the minors",
			args: args{family: ecosystemTypes.EcosystemTypeRocky, holes: [][2]string{{"0:5.14.0-611.54.1.el9_7", "0:5.14.0-612"}, {"0:5.14.0-687.59.1.el9_8", "0:5.14.0-688"}}},
			want: [][2]string{{"0:5.14.0-611.54.1.el9_7", "0:5.14.0-612"}, {"0:5.14.0-687.59.1.el9_8", "0:5.14.0-688"}},
		},
		{
			name: "a newer minor made from a lower release",
			args: args{family: ecosystemTypes.EcosystemTypeRocky, holes: [][2]string{{"0:2.9.13-9.el9_4", "0:2.9.13-9.el9_5"}, {"0:2.9.13-6.el9_5.2", "0:2.9.13-6.el9_6"}}},
			want: [][2]string{{"0:2.9.13-6.el9_5.2", "0:2.9.13-6.el9_6"}, {"0:2.9.13-9.el9_4", "0:2.9.13-9.el9_5"}},
		},
		{
			name: "touching each other",
			args: args{family: ecosystemTypes.EcosystemTypeRocky, holes: [][2]string{{"0:115.5.0-1.el8_1", "0:115.5.0-1.el8_2"}, {"0:115.5.0-1.el8_2", "0:115.5.0-1.el8_3"}, {"0:115.5.0-1.el8_4", "0:115.5.0-1.el8_5"}}},
			want: [][2]string{{"0:115.5.0-1.el8_1", "0:115.5.0-1.el8_3"}, {"0:115.5.0-1.el8_4", "0:115.5.0-1.el8_5"}},
		},
		{
			name: "overlapping, the first ending further",
			args: args{family: ecosystemTypes.EcosystemTypeRocky, holes: [][2]string{{"0:1.0-1.el9_4", "0:1.0-9"}, {"0:1.0-2.el9_4", "0:1.0-3"}}},
			want: [][2]string{{"0:1.0-1.el9_4", "0:1.0-9"}},
		},
		{
			name:    "versions the family does not compare",
			args:    args{family: ecosystemTypes.EcosystemTypeRocky, holes: [][2]string{{"0:5.14.0-687.61.1.el9_8.cloud.1.0", "0:5.14.0-688"}, {"0:5.14.0-611.54.1.el9_7", "0:5.14.0-612"}}},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := rhelminor.MergeHoles(tt.args.family, tt.args.holes)
			if (err != nil) != tt.wantErr {
				t.Fatalf("MergeHoles() error = %v, wantErr %v", err, tt.wantErr)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("MergeHoles() (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestCheckHoles(t *testing.T) {
	type args struct {
		family ecosystemTypes.Ecosystem
		fixed  string
		holes  [][2]string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{
			name: "one hole",
			args: args{family: ecosystemTypes.EcosystemTypeRocky, fixed: "0:5.14.0-741.24.1.el9_9", holes: [][2]string{{"0:5.14.0-687.59.1.el9_8", "0:5.14.0-688"}}},
		},
		{
			name: "two holes",
			args: args{family: ecosystemTypes.EcosystemTypeRocky, fixed: "0:5.14.0-741.24.1.el9_9", holes: [][2]string{{"0:5.14.0-611.54.1.el9_7", "0:5.14.0-612"}, {"0:5.14.0-687.59.1.el9_8", "0:5.14.0-688"}}},
		},
		{
			name: "hole reaching the fix",
			args: args{family: ecosystemTypes.EcosystemTypeRocky, fixed: "0:115.5.0-1.el8_2", holes: [][2]string{{"0:115.5.0-1.el8_1", "0:115.5.0-1.el8_2"}}},
		},
		{
			name:    "holes touching each other, not merged",
			args:    args{family: ecosystemTypes.EcosystemTypeRocky, fixed: "0:5.14.0-741.24.1.el9_9", holes: [][2]string{{"0:5.14.0-611.54.1.el9_7", "0:5.14.0-612"}, {"0:5.14.0-612", "0:5.14.0-613"}}},
			wantErr: true,
		},
		{
			name:    "hole reaching past the fix",
			args:    args{family: ecosystemTypes.EcosystemTypeRocky, fixed: "0:5.14.0-687.70.1.el9_8", holes: [][2]string{{"0:5.14.0-687.59.1.el9_8", "0:5.14.0-688"}}},
			wantErr: true,
		},
		{
			name:    "hole above the fix",
			args:    args{family: ecosystemTypes.EcosystemTypeRocky, fixed: "0:5.14.0-687.1.1.el9_8", holes: [][2]string{{"0:5.14.0-687.59.1.el9_8", "0:5.14.0-688"}}},
			wantErr: true,
		},
		{
			name:    "SIG Cloud fix around a hole of the distribution's",
			args:    args{family: ecosystemTypes.EcosystemTypeRocky, fixed: "0:5.14.0-741.22.1.el9_9.cloud.1.0", holes: [][2]string{{"0:5.14.0-687.59.1.el9_8", "0:5.14.0-688"}}},
			wantErr: true,
		},
		{
			name:    "hole from a SIG Cloud fix",
			args:    args{family: ecosystemTypes.EcosystemTypeRocky, fixed: "0:5.14.0-741.24.1.el9_9", holes: [][2]string{{"0:5.14.0-687.61.1.el9_8.cloud.1.0", "0:5.14.0-688"}}},
			wantErr: true,
		},
		{
			name: "no .cloud rule for alma",
			args: args{family: ecosystemTypes.EcosystemTypeAlma, fixed: "0:5.14.0-741.22.1.el9_9.cloud.1.0", holes: [][2]string{{"0:5.14.0-687.59.1.el9_8", "0:5.14.0-688"}}},
		},
		{
			name:    "hole from a modular fix for alma",
			args:    args{family: ecosystemTypes.EcosystemTypeAlma, fixed: "0:4.18.0-553.5.1.el8_10", holes: [][2]string{{"0:4.18.0-513.24.1.module_el8.9.0+3+abcdef12", "0:4.18.0-514"}}},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := rhelminor.CheckHoles(tt.args.family, tt.args.fixed, tt.args.holes); (err != nil) != tt.wantErr {
				t.Errorf("CheckHoles() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
