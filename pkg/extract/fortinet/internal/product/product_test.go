package product_test

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/knqyf263/go-cpe/common"
	"github.com/knqyf263/go-cpe/naming"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/fortinet/internal/product"
	ccTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion"
	ccRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
)

func TestBakeVersion(t *testing.T) {
	type args struct {
		cpe     string
		version string
	}
	tests := []struct {
		name    string
		args    args
		want    string
		wantErr bool
	}{
		{
			name: "concrete version",
			args: args{cpe: "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", version: "7.4.3"},
			want: "cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*",
		},
		{
			name: "hyphenated version",
			args: args{cpe: "cpe:2.3:o:fortinet:fortiswitch:*:*:*:*:*:*:*:*", version: "6.1-2-29"},
			want: "cpe:2.3:o:fortinet:fortiswitch:6.1-2-29:*:*:*:*:*:*:*",
		},
		{
			name:    "invalid cpe",
			args:    args{cpe: "not-a-cpe", version: "1.0.0"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := product.BakeVersion(tt.args.cpe, tt.args.version)
			if (err != nil) != tt.wantErr {
				t.Fatalf("BakeVersion() error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("BakeVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}

// IsExactVersion honors per-product version arity: the same "X.Y" token is a
// concrete release for a two-component product (IPS Engine "7.166") but a
// train for a three-component one (FortiOS "7.4"). FortiSandbox Cloud/PaaS
// stay on the three-component rule: their two-component tokens ("23.4",
// "5.0") sit above real build-suffixed releases ("23.4.4350", "5.0.4") in the
// corpus, i.e. they are trains.
func TestIsExactVersion(t *testing.T) {
	type args struct {
		name string
		ver  string
	}
	tests := []struct {
		name string
		args args
		want bool
	}{
		// Three-component products: >= 3 components is exact, "X.Y" / "X" are trains.
		{name: "three-component product: three components is exact", args: args{name: "FortiOS", ver: "7.4.3"}, want: true},
		{name: "three-component product: four components is exact", args: args{name: "FortiOS", ver: "7.4.3.1"}, want: true},
		{name: "three-component product: letter component is exact", args: args{name: "FortiSASE", ver: "25.2.a"}, want: true},
		{name: "three-component product: four components with letter is exact", args: args{name: "FortiSASE", ver: "25.1.a.2"}, want: true},
		{name: "three-component product: two components is a train", args: args{name: "FortiOS", ver: "7.4"}, want: false},
		{name: "three-component product: bare major is a train", args: args{name: "FortiOS", ver: "24"}, want: false},
		{name: "three-component product: empty version is not exact", args: args{name: "FortiOS", ver: ""}, want: false},
		{name: "FortiSandbox stays on the three-component rule", args: args{name: "FortiSandbox", ver: "5.0"}, want: false},
		// Two-component products: "X.Y" is exact, a bare major is a train.
		{name: "two-component product: two components is exact", args: args{name: "FortiAuthenticator OutlookAgent", ver: "2.1"}, want: true},
		{name: "two-component product: large minor is exact", args: args{name: "IPS Engine", ver: "7.166"}, want: true},
		{name: "two-component product: bare major is a train", args: args{name: "IPS Engine", ver: "7"}, want: false},
		{name: "two-component product: AV Engine two components is exact", args: args{name: "AV Engine", ver: "6.137"}, want: true},
		{name: "two-component product: legacy three components is still exact", args: args{name: "AV Engine", ver: "4.4.54"}, want: true},
		{name: "two-component product: empty version is not exact", args: args{name: "AV Engine", ver: ""}, want: false},
		// FortiSandbox Cloud/PaaS mix year-based and build-suffixed schemes;
		// their two-component tokens are trains (23.4 < 23.4.4350 exists).
		{name: "FortiSandbox Cloud: year-based two components is a train", args: args{name: "FortiSandbox Cloud", ver: "23.4"}, want: false},
		{name: "FortiSandbox Cloud: three components is exact", args: args{name: "FortiSandbox Cloud", ver: "5.0.4"}, want: true},
		{name: "FortiSandbox PaaS: year-based two components is a train", args: args{name: "FortiSandbox PaaS", ver: "23.4"}, want: false},
		{name: "FortiSandbox PaaS: build-suffixed release is exact", args: args{name: "FortiSandbox PaaS", ver: "23.4.4350"}, want: true},
		// FortiSASE-Sovereign follows FortiSASE's milestone-letter scheme: a
		// lettered release is exact, and a bare "25.2" (as FG-IR-26-227 lists
		// it next to 25.3.a, 25.4.a and 26.2.c) is the train below 25.2.a.
		{name: "FortiSASE-Sovereign: letter component is exact", args: args{name: "FortiSASE-Sovereign", ver: "25.3.a"}, want: true},
		{name: "FortiSASE-Sovereign: two components is a train", args: args{name: "FortiSASE-Sovereign", ver: "25.2"}, want: false},
		// Unknown product falls back to the three-component rule.
		{name: "unknown product: two components is a train", args: args{name: "FortiNonexistent", ver: "1.2"}, want: false},
		{name: "unknown product: three components is exact", args: args{name: "FortiNonexistent", ver: "1.2.3"}, want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := product.IsExactVersion(tt.args.name, tt.args.ver); got != tt.want {
				t.Errorf("IsExactVersion(%q, %q) = %v, want %v", tt.args.name, tt.args.ver, got, tt.want)
			}
		})
	}
}

func TestNonNumericVersioned(t *testing.T) {
	tests := []struct {
		name string
		rt   ccRangeTypes.RangeType
		want bool
	}{
		{name: "FortiSASE", rt: ccRangeTypes.RangeTypeFortinetFortiSASE, want: true},
		{name: "FortiSASE-Sovereign", rt: ccRangeTypes.RangeTypeFortinetFortiSASESovereign, want: true},
		{name: "FortiOS", rt: ccRangeTypes.RangeTypeFortinetFortiOS, want: false},
		{name: "unknown range type", rt: ccRangeTypes.RangeTypeUnknown, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := product.NonNumericVersioned(tt.rt); got != tt.want {
				t.Errorf("NonNumericVersioned(%q) = %v, want %v", tt.rt, got, tt.want)
			}
		})
	}
}

func TestValidateVersion(t *testing.T) {
	type args struct {
		rt  ccRangeTypes.RangeType
		ver string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		// The non-numeric scheme: numbers and single lowercase letters.
		{name: "non-numeric: milestone", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "25.2.a"}},
		{name: "non-numeric: maintenance release of a milestone", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "25.1.a.2"}},
		{name: "non-numeric: numeric release", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "26.3.1"}},
		{name: "non-numeric: hotfix of a numeric release", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "26.3.1.a"}},
		{name: "non-numeric: Sovereign milestone", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASESovereign, ver: "26.2.c"}},
		{name: "non-numeric: underscore-joined letter", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "26.3.1_a"}, wantErr: true},
		{name: "non-numeric: letter joined to a number", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "24.4.b1"}, wantErr: true},
		{name: "non-numeric: multi-letter component", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "25.2.alpha"}, wantErr: true},
		// The numeric scheme: numbers only.
		{name: "numeric: release", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiOS, ver: "7.4.3"}},
		{name: "numeric: milestone", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiOS, ver: "25.2.a"}, wantErr: true},
		{name: "numeric: wildcard component", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiOS, ver: "7.0.x"}, wantErr: true},
		{name: "numeric: leading v", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiOS, ver: "v7.0.0"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := product.ValidateVersion(tt.args.rt, tt.args.ver); (err != nil) != tt.wantErr {
				t.Errorf("ValidateVersion(%q, %q) error = %v, wantErr %v", tt.args.rt, tt.args.ver, err, tt.wantErr)
			}
		})
	}
}

func TestNormalizeVersion(t *testing.T) {
	type args struct {
		rt  ccRangeTypes.RangeType
		ver string
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		// The misspellings of FortiSASE releases the advisories carry, as the
		// release notes spell those releases.
		{name: "underscore-joined hotfix", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "26.3.1_a"}, want: "26.3.1.a"},
		{name: "maintenance number joined to its milestone", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "24.4.b1"}, want: "24.4.b.1"},
		// FortiSASE-Sovereign follows the same scheme.
		{name: "Sovereign underscore-joined hotfix", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASESovereign, ver: "26.2.1_a"}, want: "26.2.1.a"},
		// Releases already spelled as the release notes spell them.
		{name: "milestone", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "25.2.a"}, want: "25.2.a"},
		{name: "maintenance release of a milestone", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "25.1.a.2"}, want: "25.1.a.2"},
		{name: "hotfix", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "26.3.1.a"}, want: "26.3.1.a"},
		// Any other shape is left for the caller's validation to reject.
		{name: "underscore-joined letter after a four-component release", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "26.3.1.2_a"}, want: "26.3.1.2_a"},
		{name: "underscore-joined letters", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "26.3.1_ab"}, want: "26.3.1_ab"},
		{name: "two-digit number joined to a milestone", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "25.1.a10"}, want: "25.1.a10"},
		// A numeric-versioned range type's versions are never respelled.
		{name: "numeric range type underscore-joined letter", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiOS, ver: "7.4.1_a"}, want: "7.4.1_a"},
		{name: "unknown range type", args: args{rt: ccRangeTypes.RangeTypeUnknown, ver: "26.3.1_a"}, want: "26.3.1_a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := product.NormalizeVersion(tt.args.rt, tt.args.ver); got != tt.want {
				t.Errorf("NormalizeVersion(%q, %q) = %q, want %q", tt.args.rt, tt.args.ver, got, tt.want)
			}
		})
	}
}

func TestUnpaddedVersion(t *testing.T) {
	type args struct {
		rt  ccRangeTypes.RangeType
		ver string
	}
	tests := []struct {
		name    string
		args    args
		want    string
		wantErr bool
	}{
		// The zero-padded spellings the CVRF gives since 2026-12.
		{name: "every component padded", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiDDoS, ver: "05.01.00"}, want: "5.1.0"},
		{name: "padded zero major", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiDDoS, ver: "00.04.10"}, want: "0.4.10"},
		{name: "padded build", args: args{rt: ccRangeTypes.RangeTypeFortinetAntivirusEngine, ver: "6.2.00137"}, want: "6.2.137"},
		{name: "padded build after a zero minor", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiOSIPSEngine, ver: "7.0.0166"}, want: "7.0.166"},
		// A version with no padded component comes back as given, trailing
		// zero components included.
		{name: "release", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiDDoS, ver: "5.1.0"}, want: "5.1.0"},
		{name: "zero components", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiOS, ver: "7.0.0"}, want: "7.0.0"},
		{name: "two-component build", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiOSIPSEngine, ver: "7.166"}, want: "7.166"},
		// The non-numeric scheme drops the zeros of its numeric components
		// and keeps its letters.
		{name: "non-numeric: milestone", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "25.4.b"}, want: "25.4.b"},
		{name: "non-numeric: padded numeric component", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "25.04.b.01"}, want: "25.4.b.1"},
		// A version the scheme does not parse is an error, not guessed at.
		{name: "numeric: wildcard component", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiOS, ver: "7.0.x"}, wantErr: true},
		{name: "non-numeric: letter joined to a number", args: args{rt: ccRangeTypes.RangeTypeFortinetFortiSASE, ver: "24.4.b1"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := product.UnpaddedVersion(tt.args.rt, tt.args.ver)
			if (err != nil) != tt.wantErr {
				t.Fatalf("UnpaddedVersion(%q, %q) error = %v, wantErr %v", tt.args.rt, tt.args.ver, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("UnpaddedVersion(%q, %q) = %q, want %q", tt.args.rt, tt.args.ver, got, tt.want)
			}
		})
	}
}

func TestTrainRange(t *testing.T) {
	type args struct {
		name  string
		train string
	}
	tests := []struct {
		name    string
		args    args
		want    ccRangeTypes.Range
		wantErr bool
	}{
		{name: "two-component train", args: args{name: "FortiOS", train: "7.0"}, want: ccRangeTypes.Range{GreaterEqual: "7.0", LessThan: "7.1"}},
		{name: "bare major train", args: args{name: "FortiOS", train: "7"}, want: ccRangeTypes.Range{GreaterEqual: "7", LessThan: "8"}},
		{name: "year-based bare major train", args: args{name: "FortiSandbox Cloud", train: "24"}, want: ccRangeTypes.Range{GreaterEqual: "24", LessThan: "25"}},
		{name: "milestone-letter product two-component train", args: args{name: "FortiSASE-Sovereign", train: "25.2"}, want: ccRangeTypes.Range{GreaterEqual: "25.2", LessThan: "25.3"}},
		// Unknown product falls back to the three-component rule; also
		// exercises the multi-digit last-component increment.
		{name: "unknown product multi-digit last component", args: args{name: "FortiNonexistent", train: "6.253"}, want: ccRangeTypes.Range{GreaterEqual: "6.253", LessThan: "6.254"}},
		{name: "non-numeric token", args: args{name: "FortiOS", train: "abc"}, wantErr: true},
		{name: "concrete three-component version is not a train", args: args{name: "FortiOS", train: "7.0.0"}, wantErr: true},
		{name: "concrete four-component version is not a train", args: args{name: "FortiOS", train: "7.4.3.1"}, wantErr: true},
		// For a twoComponentVersions product even "X.Y" is a concrete release,
		// not a train; a bare major still ranges.
		{name: "two-component product: two components is not a train", args: args{name: "IPS Engine", train: "7.166"}, wantErr: true},
		{name: "two-component product: bare major train", args: args{name: "IPS Engine", train: "7"}, want: ccRangeTypes.Range{GreaterEqual: "7", LessThan: "8"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := product.TrainRange(tt.args.name, tt.args.train)
			if (err != nil) != tt.wantErr {
				t.Fatalf("TrainRange(%q, %q) error = %v, wantErr %v", tt.args.name, tt.args.train, err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("TrainRange(%q, %q) (-want +got):\n%s", tt.args.name, tt.args.train, diff)
			}
		})
	}
}

func TestResolve(t *testing.T) {
	tests := []struct {
		name      string
		wantCPEs  []string
		wantRange ccRangeTypes.RangeType
		wantOK    bool
	}{
		// Fortinet's CNA CPE and NVD's agree.
		{name: "FortiOS", wantCPEs: []string{"cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiOS, wantOK: true},
		{name: "FortiSASE", wantCPEs: []string{"cpe:2.3:a:fortinet:fortisase:*:*:*:*:*:*:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiSASE, wantOK: true},
		// The CNA CPE first, then the CPE published before it.
		{name: "  FortiProxy  ", wantCPEs: []string{"cpe:2.3:a:fortinet:fortiproxy:*:*:*:*:*:*:*:*", "cpe:2.3:o:fortinet:fortiproxy:*:*:*:*:*:*:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiProxy, wantOK: true},
		// A platform variant takes NVD's product with NVD's target_sw, Mac
		// both the current and the older one.
		{name: "FortiClientWindows", wantCPEs: []string{"cpe:2.3:a:fortinet:forticlientwindows:*:*:*:*:*:*:*:*", "cpe:2.3:a:fortinet:forticlient:*:*:*:*:*:windows:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiClient, wantOK: true},
		{name: "FortiClientMac", wantCPEs: []string{"cpe:2.3:a:fortinet:forticlientmac:*:*:*:*:*:*:*:*", "cpe:2.3:a:fortinet:forticlient:*:*:*:*:*:macos:*:*", "cpe:2.3:a:fortinet:forticlient:*:*:*:*:*:mac_os_x:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiClient, wantOK: true},
		// CVE-2026-121529, the only record naming FortiClientWindowsPAM, gives it
		// its own CPE, and NVD has none: the CNA CPE alone, with the FortiClient
		// range type its releases follow.
		{name: "FortiClientWindowsPAM", wantCPEs: []string{"cpe:2.3:a:fortinet:forticlientwindowspam:*:*:*:*:*:*:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiClient, wantOK: true},
		// Fortinet's records name FortiSOAR apart from its PaaS and on-premise
		// deployments, which NVD folds into FortiSOAR.
		{name: "FortiSOAR", wantCPEs: []string{"cpe:2.3:a:fortinet:fortisoar:*:*:*:*:*:*:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiSOAR, wantOK: true},
		{name: "FortiSOAR PaaS", wantCPEs: []string{"cpe:2.3:a:fortinet:fortisoarpaas:*:*:*:*:*:*:*:*", "cpe:2.3:a:fortinet:fortisoar:*:*:*:*:*:*:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiSOAR, wantOK: true},
		// The agent takes NVD's product for it, not FortiAuthenticator's.
		{name: "FortiAuthenticator OutlookAgent", wantCPEs: []string{"cpe:2.3:a:fortinet:fortiauthenticatoroutlookagent:*:*:*:*:*:*:*:*", "cpe:2.3:a:fortinet:fortiauthenticator_agent_for_microsoft_outlook_web_access:*:*:*:*:*:*:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiAuthenticator, wantOK: true},
		// No Fortinet CVE record gives FortiSIEM Cloud a CPE yet, nor does NVD:
		// the CNA's naming rule, and "a" for a service.
		{name: "FortiSIEM Cloud", wantCPEs: []string{"cpe:2.3:a:fortinet:fortisiemcloud:*:*:*:*:*:*:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiSIEMCloud, wantOK: true},
		// Neither do the CVE records of the FG-IR-26-227/228/234/247/251
		// advisories that first list FortiSASE-Sovereign (they name only
		// FortiManager, FortiAnalyzer and their Cloud services), nor NVD: the
		// CNA's naming rule, "a" as for FortiSASE, and its own range type.
		{name: "FortiSASE-Sovereign", wantCPEs: []string{"cpe:2.3:a:fortinet:fortisase-sovereign:*:*:*:*:*:*:*:*"}, wantRange: ccRangeTypes.RangeTypeFortinetFortiSASESovereign, wantOK: true},
		{name: "Nonexistent Product", wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cpes, rt, ok := product.Resolve(tt.name)
			if ok != tt.wantOK || rt != tt.wantRange {
				t.Errorf("Resolve(%q) = (_, %v, %v), want (_, %v, %v)", tt.name, rt, ok, tt.wantRange, tt.wantOK)
			}
			if diff := cmp.Diff(tt.wantCPEs, cpes); diff != "" {
				t.Errorf("Resolve(%q) cpes (-want +got):\n%s", tt.name, diff)
			}
		})
	}
}

// Every product has a CNA CPE, and its CPEs are well-formed, Fortinet's,
// version-wildcarded and unrepeated.
func TestTableCPEs(t *testing.T) {
	for _, name := range product.Names() {
		cna, nvd := product.CPEs(name)
		if len(cna) == 0 {
			t.Errorf("%q: no CNA CPE", name)
		}
		seen := make(map[string]bool, len(cna)+len(nvd))
		for _, cpe := range slices.Concat(cna, nvd) {
			if seen[cpe] {
				t.Errorf("%q: CPE %q repeated", name, cpe)
			}
			seen[cpe] = true
			wfn, err := naming.UnbindFS(cpe)
			if err != nil {
				t.Errorf("%q: unbind %q: %v", name, cpe, err)
				continue
			}
			if v, ok := wfn.Get(common.AttributeVendor).(string); !ok || v != "fortinet" {
				t.Errorf("%q: CPE %q vendor is not fortinet", name, cpe)
			}
			// ANY, not just any logical value: NA ("-") would claim the
			// product has no version.
			if v, ok := wfn.Get(common.AttributeVersion).(common.LogicalValue); !ok || !v.IsANY() {
				t.Errorf("%q: CPE %q version is not ANY", name, cpe)
			}
		}
	}
}

// The CPE of an unconverted criterion is never matched, but it is still a CPE
// that the data carries, and cpecriterion unbinds it before it reads the
// Range, so it has to bind like any other: Accept then takes no query, and
// fails none.
func TestVendorCPEBinds(t *testing.T) {
	c := product.UnconvertedCriterion("FortiOS", "7.x")
	for _, query := range []string{"cpe:2.3:o:fortinet:fortios:7.0.4:*:*:*:*:*:*:*", product.VendorCPE} {
		if got, _, err := c.CPE.Accept(ccTypes.Query{CPE: query}); err != nil || got != ccTypes.MatchQualityNone {
			t.Errorf("Accept(%q) = %v, %v, want %v, nil", query, got, err, ccTypes.MatchQualityNone)
		}
	}
}

func TestUnconvertedCriterion(t *testing.T) {
	tests := []struct {
		name    string
		product string
		version string
		wantDsc string
	}{
		{name: "product Resolve knows", product: "FortiOS", version: "7.0.x", wantDsc: "FortiOS 7.0.x"},
		{name: "product Resolve does not know", product: "FortiExample", version: "1.0.0", wantDsc: "FortiExample 1.0.0"},
		{name: "no version", product: "FortiExample", wantDsc: "FortiExample"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := product.UnconvertedCriterion(tt.product, tt.version)
			if c.CPE == nil || c.CPE.Range == nil || c.CPE.Range.Published == nil {
				t.Fatalf("UnconvertedCriterion() = %+v, want a CPE criterion with an unconverted Range.Published", c)
			}
			if got := string(c.CPE.CPE); got != product.VendorCPE {
				t.Errorf("CPE = %q, want %q", got, product.VendorCPE)
			}
			if got := c.CPE.Range.Type; got != ccRangeTypes.RangeTypeUnconverted {
				t.Errorf("Range.Type = %q, want %q", got, ccRangeTypes.RangeTypeUnconverted)
			}
			if got := c.CPE.Range.Published.Description; got != tt.wantDsc {
				t.Errorf("Description = %q, want %q", got, tt.wantDsc)
			}
		})
	}
}
