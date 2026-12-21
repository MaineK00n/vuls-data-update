package affected_test

import (
	"testing"

	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
)

func TestUnconvertedReason_Compare(t *testing.T) {
	type args struct {
		x affectedTypes.UnconvertedReason
		y affectedTypes.UnconvertedReason
	}
	tests := []struct {
		name string
		args args
		want int
	}{
		{
			name: "equal",
			args: args{x: affectedTypes.UnconvertedReasonNoCPE, y: affectedTypes.UnconvertedReasonNoCPE},
			want: 0,
		},
		{
			name: "declaration order wins over lexicographic",
			args: args{x: affectedTypes.UnconvertedReasonNoVersion, y: affectedTypes.UnconvertedReasonMissingVersion},
			want: -1,
		},
		{
			name: "unknown sorts after known",
			args: args{x: "a-newer-reason", y: affectedTypes.UnconvertedReasonMissingVersion},
			want: +1,
		},
		{
			name: "unset sorts after known",
			args: args{x: "", y: affectedTypes.UnconvertedReasonNoVersion},
			want: +1,
		},
		{
			name: "unknown values lexicographic",
			args: args{x: "b-newer-reason", y: "a-newer-reason"},
			want: +1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.args.x.Compare(tt.args.y); got != tt.want {
				t.Errorf("UnconvertedReason.Compare() = %v, want %v", got, tt.want)
			}
		})
	}
}
