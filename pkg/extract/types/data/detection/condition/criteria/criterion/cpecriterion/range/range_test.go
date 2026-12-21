package cpecriterionrange_test

import (
	stderrors "errors"
	"testing"

	ccRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
)

func TestCompare(t *testing.T) {
	type args struct {
		x ccRangeTypes.Range
		y ccRangeTypes.Range
	}
	tests := []struct {
		name string
		args args
		want int
	}{
		{
			name: "both empty",
			args: args{x: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER}, y: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER}},
			want: 0,
		},
		{
			name: "identical",
			args: args{
				x: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0", LessThan: "2.0.0"},
				y: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0", LessThan: "2.0.0"},
			},
			want: 0,
		},
		{
			name: "published nil sorts first",
			args: args{
				x: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeUnconverted},
				y: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeUnconverted, Published: &affectedTypes.Published{Fixed: "6.2.8-h2"}},
			},
			want: -1,
		},
		{
			name: "published fixed compared",
			args: args{
				x: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeUnconverted, Published: &affectedTypes.Published{Fixed: "6.2.8-h2"}},
				y: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeUnconverted, Published: &affectedTypes.Published{Fixed: "6.2.8-h1"}},
			},
			want: +1,
		},
		{
			name: "reason decides before published",
			args: args{
				x: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeUnconverted, Reason: affectedTypes.UnconvertedReasonNoCPE, Published: &affectedTypes.Published{Fixed: "6.2.8-h1"}},
				y: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeUnconverted, Reason: affectedTypes.UnconvertedReasonNoVersion, Published: &affectedTypes.Published{Fixed: "6.2.8-h2"}},
			},
			want: +1,
		},
		{
			name: "ge smaller wins (lex)",
			args: args{
				x: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0"},
				y: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "2.0.0"},
			},
			want: -1,
		},
		{
			name: "ge larger wins (lex)",
			args: args{
				x: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "2.0.0"},
				y: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0"},
			},
			want: +1,
		},
		{
			name: "ge equal, gt empty < gt non-empty",
			args: args{
				x: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0"},
				y: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0", GreaterThan: "1.5.0"},
			},
			want: -1,
		},
		{
			name: "ge/gt equal, lt differs",
			args: args{
				x: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0", LessThan: "2.0.0"},
				y: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0", LessThan: "3.0.0"},
			},
			want: -1,
		},
		{
			name: "ge/gt/le equal, lt differs (last field of cmp.Or chain)",
			args: args{
				x: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, LessEqual: "2.0.0", LessThan: "3.0.0"},
				y: ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, LessEqual: "2.0.0", LessThan: "2.5.0"},
			},
			want: +1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ccRangeTypes.Compare(tt.args.x, tt.args.y); got != tt.want {
				t.Errorf("Compare() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRange_Accept(t *testing.T) {
	tests := []struct {
		name    string
		r       ccRangeTypes.Range
		v       string
		want    bool
		wantErr bool
	}{
		{
			// "No version constraint" is expressed by Criterion.Range == nil;
			// an endpoint-less Range expresses nothing, cannot be evaluated,
			// and is reported as a non-fatal empty-range warning.
			name:    "endpoint-less range reports empty-range",
			r:       ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER},
			v:       "1.0.0",
			want:    false,
			wantErr: true,
		},
		{
			name: "ge inclusive lower, equal",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0"},
			v:    "1.0.0",
			want: true,
		},
		{
			name: "ge inclusive lower, below",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0"},
			v:    "0.9.9",
			want: false,
		},
		{
			name: "gt exclusive lower, equal rejected",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterThan: "1.0.0"},
			v:    "1.0.0",
			want: false,
		},
		{
			name: "gt exclusive lower, above",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterThan: "1.0.0"},
			v:    "1.0.1",
			want: true,
		},
		{
			name: "le inclusive upper, equal",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, LessEqual: "2.0.0"},
			v:    "2.0.0",
			want: true,
		},
		{
			name: "le inclusive upper, above",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, LessEqual: "2.0.0"},
			v:    "2.0.1",
			want: false,
		},
		{
			name: "lt exclusive upper, equal rejected",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, LessThan: "2.0.0"},
			v:    "2.0.0",
			want: false,
		},
		{
			name: "lt exclusive upper, below",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, LessThan: "2.0.0"},
			v:    "1.9.9",
			want: true,
		},
		{
			name: "ge+lt window, in",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0", LessThan: "2.0.0"},
			v:    "1.5.0",
			want: true,
		},
		{
			name: "ge+lt window, below",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0", LessThan: "2.0.0"},
			v:    "0.9.0",
			want: false,
		},
		{
			name: "ge+lt window, at upper bound",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, GreaterEqual: "1.0.0", LessThan: "2.0.0"},
			v:    "2.0.0",
			want: false,
		},
		{
			name: "unparseable v yields false, no error",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, LessThan: "2.0.0"},
			v:    "not-a-semver",
			want: false,
		},
		{
			name: "Version (loose) accepts 4-segment",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeVersion, LessThan: "9.16.20.0"},
			v:    "9.16.19.0",
			want: true,
		},
		{
			name: "Version (loose) rejects above bound",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeVersion, LessThan: "9.16.20.0"},
			v:    "9.16.21.0",
			want: false,
		},
		{
			name: "PAN-OS hotfix above base accepted within window",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypePANOS, GreaterEqual: "11.2.0", LessThan: "11.2.4-h1"},
			v:    "11.2.4",
			want: true,
		},
		{
			name: "PAN-OS hotfix at upper bound rejected",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypePANOS, GreaterEqual: "11.2.0", LessThan: "11.2.4-h1"},
			v:    "11.2.4-h1",
			want: false,
		},
		{
			name: "Unknown type never matches",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeUnknown, LessThan: "2.0.0"},
			v:    "1.0.0",
			want: false,
		},
		{
			name:    "unset type (zero) is unevaluable",
			r:       ccRangeTypes.Range{LessThan: "2.0.0"},
			v:       "1.0.0",
			want:    false,
			wantErr: true,
		},
		{
			name: "unparseable bound is swallowed as graceful non-match (CompareError classified)",
			r:    ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeSEMVER, LessThan: "not-a-semver"},
			v:    "1.0.0",
			want: false,
		},
		{
			// The empty-ness is the anomaly, not the type: even the declared
			// "unknown" value warns when it carries no endpoints.
			name:    "empty range with Type=Unknown reports empty-range",
			r:       ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeUnknown},
			v:       "1.0.0",
			want:    false,
			wantErr: true,
		},
		{
			// Data written by a newer vuls-data-update may carry a range type
			// this build does not know. Accept reports the non-fatal
			// *warning.UnevaluableError — a sentinel for the criterion layer
			// to catch and record as a skip, not a fatal abort of detection.
			name:    "unsupported type (newer data) reports unevaluable",
			r:       ccRangeTypes.Range{Type: ccRangeTypes.RangeType("fortinet-fortifuture"), LessThan: "1.0.0"},
			v:       "0.9.0",
			want:    false,
			wantErr: true,
		},
		{
			// Endpoint-less: expresses nothing regardless of the type — it
			// may also be a newer range type whose constraints live in JSON
			// fields this build's unmarshal dropped, so it is reported
			// rather than silently skipped.
			name:    "unsupported type (newer data) with no bounds reports empty-range",
			r:       ccRangeTypes.Range{Type: ccRangeTypes.RangeType("fortinet-fortifuture")},
			v:       "1.0.0",
			want:    false,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.r.Accept(tt.v)
			if (err != nil) != tt.wantErr {
				t.Errorf("Accept() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("Accept() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRangeType_CompareVersions(t *testing.T) {
	tests := []struct {
		name    string
		t       ccRangeTypes.RangeType
		v1, v2  string
		want    int
		wantErr bool
	}{
		{name: "semver: v1 < v2", t: ccRangeTypes.RangeTypeSEMVER, v1: "1.0.0", v2: "2.0.0", want: -1},
		{name: "semver: equal", t: ccRangeTypes.RangeTypeSEMVER, v1: "1.0.0", v2: "1.0.0", want: 0},
		{name: "semver: v1 > v2", t: ccRangeTypes.RangeTypeSEMVER, v1: "2.0.0", v2: "1.0.0", want: 1},
		{name: "semver: v1 unparseable → CompareError", t: ccRangeTypes.RangeTypeSEMVER, v1: "not-a-semver", v2: "1.0.0", wantErr: true},
		{name: "semver: v2 unparseable → CompareError", t: ccRangeTypes.RangeTypeSEMVER, v1: "1.0.0", v2: "not-a-semver", wantErr: true},
		{name: "fortinet: v1 < v2", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.0.0", v2: "7.0.1", want: -1},
		{name: "fortinet: equal", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.2.0", v2: "7.2.0", want: 0},
		{name: "fortinet: v1 > v2", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.1.0", v2: "7.0.0", want: 1},
		{name: "fortinet: v1 unparseable → CompareError", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "not-a-version", v2: "7.0.0", wantErr: true},
		// Train-style tokens (as produced by product.TrainRange) must compare,
		// both against each other and against fully-qualified semver bounds.
		{name: "fortinet: train minor < train minor", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.2", v2: "7.4", want: -1},
		{name: "fortinet: train major < train major", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7", v2: "8", want: -1},
		{name: "fortinet: train equal", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.2", v2: "7.2", want: 0},
		{name: "fortinet: concrete within train lower bound (7.2.0 >= 7.2)", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.2.0", v2: "7.2", want: 0},
		{name: "fortinet: concrete below next train (7.2.5 < 7.3)", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.2.5", v2: "7.3", want: -1},
		// Non-numeric versions (FortiSASE) and build suffixes are not semver. The
		// numeric prefix decides first; an equal prefix is broken by the suffix,
		// so a lettered build sorts just after its bare train and letters order
		// sequentially — while staying inside the train range.
		{name: "fortinet: bare train below its non-numeric build (25.2 < 25.2.a)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "25.2", v2: "25.2.a", want: -1},
		{name: "fortinet: non-numeric above its bare train (25.2.a > 25.2)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "25.2.a", v2: "25.2", want: 1},
		{name: "fortinet: non-numeric below next train (25.2.a < 25.3)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "25.2.a", v2: "25.3", want: -1},
		{name: "fortinet: non-numeric above prev train (25.2.a > 25.1)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "25.2.a", v2: "25.1", want: 1},
		{name: "fortinet: sequential letters (25.2.a < 25.2.b)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "25.2.a", v2: "25.2.b", want: -1},
		{name: "fortinet: letter patch after letter (25.1.a < 25.1.a.2)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "25.1.a", v2: "25.1.a.2", want: -1},
		{name: "fortinet: numeric letter-patch ordering (25.1.a.2 < 25.1.a.10)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "25.1.a.2", v2: "25.1.a.10", want: -1},
		{name: "fortinet: nested non-numeric above bare train (25.1.a.2 > 25.1)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "25.1.a.2", v2: "25.1", want: 1},
		// FortiSASE-Sovereign shares the milestone-letter scheme (FG-IR-26-227
		// lists 25.2, 25.3.a, 25.4.a and 26.2.c).
		{name: "fortinet: sovereign bare train below its non-numeric build (25.2 < 25.2.a)", t: ccRangeTypes.RangeTypeFortinetFortiSASESovereign, v1: "25.2", v2: "25.2.a", want: -1},
		{name: "fortinet: sovereign non-numeric below next train's build (25.3.a < 25.4.a)", t: ccRangeTypes.RangeTypeFortinetFortiSASESovereign, v1: "25.3.a", v2: "25.4.a", want: -1},
		{name: "fortinet: sovereign non-numeric across years (25.4.a < 26.2.c)", t: ccRangeTypes.RangeTypeFortinetFortiSASESovereign, v1: "25.4.a", v2: "26.2.c", want: -1},
		{name: "fortinet: sovereign numeric build vs non-numeric milestone → CompareError (25.3.1 vs 25.3.a)", t: ccRangeTypes.RangeTypeFortinetFortiSASESovereign, v1: "25.3.1", v2: "25.3.a", wantErr: true},
		{name: "fortinet: pure-numeric trailing zero stays equal (7.2.0 == 7.2)", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.2.0", v2: "7.2", want: 0},
		// A numeric build vs an alphabetic milestone at the same position is
		// undefined across Fortinet's two schemes → incomparable (swallowed).
		{name: "fortinet: numeric build vs non-numeric milestone → CompareError (1.2.1 vs 1.2.a)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "1.2.1", v2: "1.2.a", wantErr: true},
		{name: "fortinet: build suffix vs train → CompareError (7.1-b5955 vs 7.1)", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.1-b5955", v2: "7.1", wantErr: true},
		{name: "fortinet: non-version vs numeric → CompareError", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "alpha", v2: "25.2", wantErr: true},
		// Empty components (consecutive/trailing dots) are malformed → incomparable.
		{name: "fortinet: consecutive dots → CompareError (7..0 vs 7.0.0)", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7..0", v2: "7.0.0", wantErr: true},
		{name: "fortinet: trailing dot → CompareError (7.2. vs 7.2)", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.2.", v2: "7.2", wantErr: true},
		// Signed / overflowing numeric components are not unsigned digits → incomparable.
		{name: "fortinet: signed component → CompareError (7.-1 vs 7.0)", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.-1", v2: "7.0", wantErr: true},
		{name: "fortinet: plus-signed component → CompareError (7.+0 vs 7.0)", t: ccRangeTypes.RangeTypeFortinetFortiOS, v1: "7.+0", v2: "7.0", wantErr: true},
		// Non-numeric components must be a single milestone letter; multi-char tokens are incomparable.
		{name: "fortinet: multi-char milestone → CompareError (25.2.alpha vs 25.2)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "25.2.alpha", v2: "25.2", wantErr: true},
		{name: "fortinet: letter+digits milestone → CompareError (25.1.a10 vs 25.1)", t: ccRangeTypes.RangeTypeFortinetFortiSASE, v1: "25.1.a10", v2: "25.1", wantErr: true},
		{name: "version (loose): 4-segment v1 < v2", t: ccRangeTypes.RangeTypeVersion, v1: "9.16.19.0", v2: "9.16.20.0", want: -1},
		{name: "version (loose): v1 unparseable → CompareError", t: ccRangeTypes.RangeTypeVersion, v1: "x.y.z.w.q", v2: "1.0", wantErr: true},
		// Apple versions: numeric dotted segments plus an optional Rapid
		// Security Response letter, which is released after the base version
		// it patches.
		{name: "apple: v1 < v2", t: ccRangeTypes.RangeTypeApple, v1: "16.5", v2: "16.5.1", want: -1},
		{name: "apple: equal", t: ccRangeTypes.RangeTypeApple, v1: "16.5.1", v2: "16.5.1", want: 0},
		{name: "apple: missing segment counts as 0 (16.4 == 16.4.0)", t: ccRangeTypes.RangeTypeApple, v1: "16.4", v2: "16.4.0", want: 0},
		{name: "apple: segments compare numerically (10.9 < 10.10)", t: ccRangeTypes.RangeTypeApple, v1: "10.9", v2: "10.10", want: -1},
		{name: "apple: base < its RSR (16.5.1 < 16.5.1 (a))", t: ccRangeTypes.RangeTypeApple, v1: "16.5.1", v2: "16.5.1 (a)", want: -1},
		{name: "apple: RSR letters order sequentially (16.5.1 (a) < 16.5.1 (c))", t: ccRangeTypes.RangeTypeApple, v1: "16.5.1 (a)", v2: "16.5.1 (c)", want: -1},
		{name: "apple: RSR < next patch (16.5.1 (c) < 16.5.2)", t: ccRangeTypes.RangeTypeApple, v1: "16.5.1 (c)", v2: "16.5.2", want: -1},
		{name: "apple: RSR equal", t: ccRangeTypes.RangeTypeApple, v1: "16.5.1 (a)", v2: "16.5.1 (a)", want: 0},
		{name: "apple: RSR above prev patch (16.5.1 (a) > 16.5)", t: ccRangeTypes.RangeTypeApple, v1: "16.5.1 (a)", v2: "16.5", want: 1},
		{name: "apple: letter without space → CompareError (16.5.1(a))", t: ccRangeTypes.RangeTypeApple, v1: "16.5.1(a)", v2: "16.5.1", wantErr: true},
		{name: "apple: multi-char letter → CompareError (16.5.1 (aa))", t: ccRangeTypes.RangeTypeApple, v1: "16.5.1 (aa)", v2: "16.5.1", wantErr: true},
		{name: "apple: non-version → CompareError", t: ccRangeTypes.RangeTypeApple, v1: "Sierra", v2: "16.5.1", wantErr: true},
		{name: "apple: trailing dot → CompareError (16.5. vs 16.5)", t: ccRangeTypes.RangeTypeApple, v1: "16.5.", v2: "16.5", wantErr: true},
		{name: "pan-os: base < hotfix (hashicorp prerelease order would invert this)", t: ccRangeTypes.RangeTypePANOS, v1: "11.2.4", v2: "11.2.4-h1", want: -1},
		{name: "pan-os: hotfix numeric order", t: ccRangeTypes.RangeTypePANOS, v1: "10.2.4-h2", v2: "10.2.4-h10", want: -1},
		{name: "pan-os: equal", t: ccRangeTypes.RangeTypePANOS, v1: "10.2.4-h10", v2: "10.2.4-h10", want: 0},
		{name: "pan-os: 2-segment unparseable → CompareError", t: ccRangeTypes.RangeTypePANOS, v1: "11.2", v2: "11.2.0", wantErr: true},
		{name: "Unknown → CompareError wrapping ErrRangeTypeUnknown", t: ccRangeTypes.RangeTypeUnknown, v1: "1.0.0", v2: "2.0.0", wantErr: true},
		{name: "Unconverted → CompareError (ErrRangeTypeUnconverted: TestRangeType_CompareVersions_Unconverted)", t: ccRangeTypes.RangeTypeUnconverted, v1: "1.0.0", v2: "2.0.0", wantErr: true},
		{name: "unset (zero) RangeType is outside the vocabulary → CompareError wrapping UnsupportedRangeTypeError", t: ccRangeTypes.RangeType(""), v1: "1.0.0", v2: "2.0.0", wantErr: true},
		{name: "unsupported RangeType (newer data) → CompareError wrapping UnsupportedRangeTypeError", t: ccRangeTypes.RangeType("fortinet-fortifuture"), v1: "1.0.0", v2: "2.0.0", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.t.CompareVersions(tt.v1, tt.v2)
			if (err != nil) != tt.wantErr {
				t.Errorf("CompareVersions() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err != nil {
				// Every failure CompareVersions raises must classify as
				// *CompareError so that Accept can catch and classify it —
				// a non-fatal unevaluable warning for
				// *UnsupportedRangeTypeError, a swallowed non-match for the
				// rest — instead of aborting detection fatally.
				if _, ok := stderrors.AsType[*ccRangeTypes.CompareError](err); !ok {
					t.Errorf("CompareVersions() error = %v, want *CompareError", err)
				}
				return
			}
			if got != tt.want {
				t.Errorf("CompareVersions() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestRangeType_CompareVersions_Unconverted(t *testing.T) {
	_, err := ccRangeTypes.RangeTypeUnconverted.CompareVersions("1.0.0", "2.0.0")
	if !stderrors.Is(err, ccRangeTypes.ErrRangeTypeUnconverted) {
		t.Errorf("CompareVersions() error = %v, want ErrRangeTypeUnconverted", err)
	}
}

func TestRangeTypes_HaveComparator(t *testing.T) {
	for _, rt := range ccRangeTypes.RangeTypes() {
		t.Run(string(rt), func(t *testing.T) {
			_, err := rt.CompareVersions("1.0.0", "2.0.0")
			if _, ok := stderrors.AsType[*ccRangeTypes.UnsupportedRangeTypeError](err); ok {
				t.Errorf("RangeTypes() contains %q but CompareVersions has no comparator for it", rt)
			}
		})
	}
}
