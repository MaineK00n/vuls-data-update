package rhelkernel_test

import (
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/internal/rhelkernel"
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
			got, ok := rhelkernel.MinorOf(tt.args)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("MinorOf() = (%d, %t), want (%d, %t)", got, ok, tt.want, tt.wantOK)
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
			name:    "holes touching each other",
			args:    args{family: ecosystemTypes.EcosystemTypeRocky, fixed: "0:5.14.0-741.24.1.el9_9", holes: [][2]string{{"0:5.14.0-611.54.1.el9_7", "0:5.14.0-612"}, {"0:5.14.0-612", "0:5.14.0-613"}}},
			wantErr: true,
		},
		{
			name:    "hole reaching the fix",
			args:    args{family: ecosystemTypes.EcosystemTypeRocky, fixed: "0:5.14.0-688", holes: [][2]string{{"0:5.14.0-687.59.1.el9_8", "0:5.14.0-688"}}},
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
			if err := rhelkernel.CheckHoles(tt.args.family, tt.args.fixed, tt.args.holes); (err != nil) != tt.wantErr {
				t.Errorf("CheckHoles() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
