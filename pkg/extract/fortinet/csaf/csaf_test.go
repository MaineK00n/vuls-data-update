package csaf_test

import (
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/fortinet/csaf"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	ccTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion"
	ccRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
	csafTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/fortinet/csaf"
)

func TestExtract(t *testing.T) {
	tests := []struct {
		name      string
		args      string
		golden    string
		hasError  bool
		wantError string
	}{
		{
			name:   "happy",
			args:   "./testdata/fixtures",
			golden: "./testdata/golden",
		},
		{
			// A product branch at the top of the tree, with no vendor branch
			// above it: the leaves moved out of it must land in the tree.
			name:   "tree fix on a tree without a vendor branch",
			args:   "./testdata/fixtures-no-vendor",
			golden: "./testdata/golden-no-vendor",
		},
		{
			name:     "tree fix no longer matching the advisory",
			args:     "./testdata/fixtures-stale-tree-fix",
			hasError: true,
		},
		{
			name:     "undefined known_not_affected product of no known shape",
			args:     "./testdata/fixtures-undefined-not-affected",
			hasError: true,
		},
		{
			name:   "unconvertible affected products beside comparable products",
			args:   "./testdata/fixtures-unconvertible-affected",
			golden: "./testdata/golden-unconvertible-affected",
		},
		{
			name:      "unconvertible known_not_affected product",
			args:      "./testdata/fixtures-unconvertible-not-affected",
			hasError:  true,
			wantError: `unexpected concrete version "7.0.x"`,
		},
		{
			name:      "affected range with an empty clause",
			args:      "./testdata/fixtures-empty-range-clause",
			hasError:  true,
			wantError: `unexpected bound ""`,
		},
		{
			name:      "unknown affected product with an inverted range",
			args:      "./testdata/fixtures-inverted-unknown-product-range",
			hasError:  true,
			wantError: "inverted range",
		},
		{
			name:     "product branch with two distinct scores",
			args:     "./testdata/fixtures-distinct-scores",
			hasError: true,
		},
		{
			name:     "product getting two profiles",
			args:     "./testdata/fixtures-conflicting-profiles",
			hasError: true,
		},
		{
			name:     "product listed both affected and not affected",
			args:     "./testdata/fixtures-contradicting-status",
			hasError: true,
		},
		{
			name:     "product listed under another product_status category",
			args:     "./testdata/fixtures-fixed-status",
			hasError: true,
		},
		{
			name:     "score naming none of the listed products",
			args:     "./testdata/fixtures-score-naming-no-listed-product",
			hasError: true,
		},
		{
			name:     "mitigation naming none of the listed products",
			args:     "./testdata/fixtures-mitigation-naming-no-listed-product",
			hasError: true,
		},
		{
			name:     "impact naming none of the listed products",
			args:     "./testdata/fixtures-impact-naming-no-listed-product",
			hasError: true,
		},
		{
			name:     "score listing a product without a cvss_v3 vector",
			args:     "./testdata/fixtures-score-without-vector",
			hasError: true,
		},
		{
			name:     "impact without details",
			args:     "./testdata/fixtures-impact-without-details",
			hasError: true,
		},
		{
			name:     "mitigation without details",
			args:     "./testdata/fixtures-mitigation-without-details",
			hasError: true,
		},
		{
			name:     "product given two distinct mitigations",
			args:     "./testdata/fixtures-distinct-mitigations",
			hasError: true,
		},
		{
			// impact-162789 and impact-379192, with no CVSS and no mitigation,
			// both hash to be401391.
			name:     "two profiles hashing to one tag",
			args:     "./testdata/fixtures-tag-collision",
			hasError: true,
		},
		{
			name:     "score naming a product the tree does not have",
			args:     "./testdata/fixtures-unknown-product",
			hasError: true,
		},
		{
			name:     "score naming a leaf product_id",
			args:     "./testdata/fixtures-leaf-reference",
			hasError: true,
		},
		{
			name:     "impact naming a leaf product_id",
			args:     "./testdata/fixtures-threat-product-ids",
			hasError: true,
		},
		{
			name:     "impact scoped by group_ids",
			args:     "./testdata/fixtures-threat-group-ids",
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			err := csaf.Extract(tt.args, csaf.WithDir(dir))
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				if tt.wantError != "" && !strings.Contains(err.Error(), tt.wantError) {
					t.Errorf("error %q does not contain %q", err, tt.wantError)
				}
			default:
				if err := utiltest.Diff(tt.golden, dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

func TestBuildProductRefs(t *testing.T) {
	tests := []struct {
		name    string
		tree    string
		want    map[string]csaf.ProductRef
		wantErr bool
	}{
		{
			name: "product family beside a product_name leaf",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version_range", "name": "FortiWeb/>=8.0.2|<=8.0.5", "product": {"name": "FortiWeb", "product_id": "FortiWeb >=8.0.2|<=8.0.5"}},
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}},
					{"category": "product_version", "name": "FortiWeb 8.0.6", "product": {"name": "FortiWeb 8.0.6", "product_id": "FortiWeb-8.0.6"}},
					{"category": "product_version", "name": "FortiWeb upcoming  7.2.13", "product": {"name": "FortiWeb upcoming  7.2.13", "product_id": "FortiWeb-upcoming  7.2.13"}}
				]}
			]}]`,
			want: map[string]csaf.ProductRef{
				"FortiWeb >=8.0.2|<=8.0.5":  csaf.NewProductRef("FortiWeb", ">=8.0.2|<=8.0.5"),
				"FortiWeb 7.2.12":           csaf.NewProductRef("FortiWeb", "7.2.12"),
				"FortiWeb-8.0.6":            csaf.NewProductRef("FortiWeb", "8.0.6"),
				"FortiWeb-upcoming  7.2.13": csaf.NewProductRef("FortiWeb", "7.2.13"),
			},
		},
		{
			name: "two product families, beside a product branch",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_family", "name": "FortiAuthenticator", "branches": [
					{"category": "product_version", "name": "FortiAuthenticator 8.0.5", "product": {"name": "FortiAuthenticator 8.0.5", "product_id": "FortiAuthenticator-8.0.5"}}
				]},
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_name", "name": "FortiAuthenticator", "product": {"name": "FortiAuthenticator", "product_id": "FortiAuthenticator"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]},
				{"category": "product", "name": "FortiOS", "branches": [
					{"category": "product_version", "name": "FortiOS/7.4.3", "product": {"name": "FortiOS", "product_id": "FortiOS 7.4.3"}}
				]}
			]}]`,
			want: map[string]csaf.ProductRef{
				"FortiAuthenticator-8.0.5": csaf.NewProductRef("FortiAuthenticator", "8.0.5"),
				"FortiWeb 7.2.12":          csaf.NewProductRef("FortiWeb", "7.2.12"),
				"FortiOS 7.4.3":            csaf.NewProductRef("FortiOS", "7.4.3"),
			},
		},
		{
			// Its leaves belong to no product, so
			// listing one fails in toCriterions.
			name: "product family without a product_name leaf or a product above it",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]}
			]}]`,
			want: map[string]csaf.ProductRef{},
		},
		{
			// No product_name leaf claims the family, so its leaves belong to the
			// product above it.
			name: "product family under a product branch",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product", "name": "FortiWeb", "branches": [
					{"category": "product_family", "name": "7.2 series", "branches": [
						{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
					]}
				]}
			]}]`,
			want: map[string]csaf.ProductRef{
				"FortiWeb 7.2.12": csaf.NewProductRef("FortiWeb", "7.2.12"),
			},
		},
		{
			name: "family leaf repeated under one product_id",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}},
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]}
			]}]`,
			want: map[string]csaf.ProductRef{
				"FortiWeb 7.2.12": csaf.NewProductRef("FortiWeb", "7.2.12"),
			},
		},
		{
			name: "product leaf repeated under one product_id",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}},
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]}
			]}]`,
			want: map[string]csaf.ProductRef{
				"FortiWeb 7.2.12": csaf.NewProductRef("FortiWeb", "7.2.12"),
			},
		},
		{
			name: "family leaves of two versions under one product_id",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}},
					{"category": "product_version", "name": "FortiWeb/7.2.9", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "family leaves of two versions under one product_id, in the other order",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.9", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}},
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "product leaves of two versions under one product_id",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}},
					{"category": "product_version", "name": "FortiWeb/7.2.9", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "product leaves of two versions under one product_id, in the other order",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.9", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}},
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "family leaf and product leaf of two versions under one product_id",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]},
				{"category": "product", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.9", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "product leaf and family leaf of two versions under one product_id",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.9", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]},
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			// The legacy dialect, in an advisory other than FG-IR-21-173.
			name: "legacy product_name branch",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb 6.4.1", "product": {"name": "FortiWeb 6.4.1", "product_id": "FortiWeb 6.4.1"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "product_name leaf without a family",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}}
			]}]`,
			wantErr: true,
		},
		{
			name: "product_name leaf whose product_id is not its name",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb-1"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "product_name leaf with two families",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}
				]},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb 8.0.6", "product": {"name": "FortiWeb 8.0.6", "product_id": "FortiWeb-8.0.6"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "family member that is not a version leaf",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product", "name": "FortiWeb", "branches": [{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}}]}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "family leaf of another product",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWebManager/7.2.12", "product": {"name": "FortiWebManager", "product_id": "FortiWebManager 7.2.12"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "family leaf with an empty expression",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version_range", "name": "FortiWeb/ ", "product": {"name": "FortiWeb", "product_id": "FortiWeb "}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "fixed release leaf whose product_id does not follow its name",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb 8.0.6", "product": {"name": "FortiWeb 8.0.6", "product_id": "FortiWeb-8.0.7"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "fixed release leaf not named after the product",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "8.0.6", "product": {"name": "8.0.6", "product_id": "FortiWeb-8.0.6"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "space-named leaf that is not a fixed release",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version", "name": "FortiWeb 8.0 all versions", "product": {"name": "FortiWeb 8.0 all versions", "product_id": "FortiWeb-8.0 all versions"}}
				]}
			]}]`,
			wantErr: true,
		},
		{
			name: "fixed release leaf of category product_version_range",
			tree: `[{"category": "vendor", "name": "Fortinet PSIRT", "branches": [
				{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
				{"category": "product_family", "name": "FortiWeb", "branches": [
					{"category": "product_version_range", "name": "FortiWeb 8.0.6", "product": {"name": "FortiWeb 8.0.6", "product_id": "FortiWeb-8.0.6"}}
				]}
			]}]`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var branches []csafTypes.Branch
			if err := json.UnmarshalRead(strings.NewReader(tt.tree), &branches); err != nil {
				t.Fatal(err)
			}
			got, err := csaf.BuildProductRefs("FG-IR-26-280", branches)
			if (err != nil) != tt.wantErr {
				t.Fatalf("buildProductRefs() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if diff := cmp.Diff(tt.want, got, cmp.AllowUnexported(csaf.ProductRef{})); diff != "" {
				t.Errorf("buildProductRefs() (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestToCriterions(t *testing.T) {
	type args struct {
		productID string
		refMap    map[string]csaf.ProductRef
	}
	tests := []struct {
		name    string
		args    args
		want    []criterionTypes.Criterion
		wantErr bool
		// wantUnconvertible is whether the error marks a product or version
		// the extractor cannot compare, which a known_affected row keeps in
		// an unconverted criterion, rather than one that fails the extract.
		wantUnconvertible bool
	}{
		{
			name: "concrete version baked",
			args: args{
				productID: "FortiOS 7.4.3",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 7.4.3": csaf.NewProductRef("FortiOS", "7.4.3"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*"),
				},
			}},
		},
		{
			// One criterion per CPE the product may be recorded under, each with
			// the same range.
			name: "product recorded under several CPEs",
			args: args{
				productID: "FortiClientMac >=7.0.0|<=7.0.5",
				refMap: map[string]csaf.ProductRef{
					"FortiClientMac >=7.0.0|<=7.0.5": csaf.NewProductRef("FortiClientMac", ">=7.0.0|<=7.0.5"),
				},
			},
			want: []criterionTypes.Criterion{
				{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:forticlientmac:*:*:*:*:*:*:*:*"),
						Range: &ccRangeTypes.Range{
							Type:         ccRangeTypes.RangeTypeFortinetFortiClient,
							GreaterEqual: "7.0.0",
							LessEqual:    "7.0.5",
						},
					},
				},
				{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:forticlient:*:*:*:*:*:macos:*:*"),
						Range: &ccRangeTypes.Range{
							Type:         ccRangeTypes.RangeTypeFortinetFortiClient,
							GreaterEqual: "7.0.0",
							LessEqual:    "7.0.5",
						},
					},
				},
				{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:forticlient:*:*:*:*:*:mac_os_x:*:*"),
						Range: &ccRangeTypes.Range{
							Type:         ccRangeTypes.RangeTypeFortinetFortiClient,
							GreaterEqual: "7.0.0",
							LessEqual:    "7.0.5",
						},
					},
				},
			},
		},
		{
			// A baked version lands in every CPE.
			name: "concrete version baked into every CPE",
			args: args{
				productID: "FortiClientWindows 7.2.4",
				refMap: map[string]csaf.ProductRef{
					"FortiClientWindows 7.2.4": csaf.NewProductRef("FortiClientWindows", "7.2.4"),
				},
			},
			want: []criterionTypes.Criterion{
				{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:forticlientwindows:7.2.4:*:*:*:*:*:*:*"),
					},
				},
				{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:forticlient:7.2.4:*:*:*:*:windows:*:*"),
					},
				},
			},
		},
		{
			name: "range expr → range, wildcard cpe",
			args: args{
				productID: "FortiOS >=7.0.0|<=7.0.5",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.0.0|<=7.0.5": csaf.NewProductRef("FortiOS", ">=7.0.0|<=7.0.5"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"),
					Range: &ccRangeTypes.Range{
						Type:         ccRangeTypes.RangeTypeFortinetFortiOS,
						GreaterEqual: "7.0.0",
						LessEqual:    "7.0.5",
					},
				},
			}},
		},
		{
			// FG-IR-26-205, 212 and 264 join the bounds with " and ", a space
			// after the operator too: a range like the "|" one, not a version to
			// bake, in every CPE of the product.
			name: "bounds joined with and → range, wildcard cpe",
			args: args{
				productID: "FortiMail >= 7.6.0 and <= 7.6.6",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >= 7.6.0 and <= 7.6.6": csaf.NewProductRef("FortiMail", ">= 7.6.0 and <= 7.6.6"),
				},
			},
			want: []criterionTypes.Criterion{
				{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortimail:*:*:*:*:*:*:*:*"),
						Range: &ccRangeTypes.Range{
							Type:         ccRangeTypes.RangeTypeFortinetFortiMail,
							GreaterEqual: "7.6.0",
							LessEqual:    "7.6.6",
						},
					},
				},
				{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        ccTypes.CPE("cpe:2.3:o:fortinet:fortimail:*:*:*:*:*:*:*:*"),
						Range: &ccRangeTypes.Range{
							Type:         ccRangeTypes.RangeTypeFortinetFortiMail,
							GreaterEqual: "7.6.0",
							LessEqual:    "7.6.6",
						},
					},
				},
			},
		},
		{
			name: "whole product (all versions)",
			args: args{
				productID: "FortiOS all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiOS all versions": csaf.NewProductRef("FortiOS", "all versions"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"),
				},
			}},
		},
		{
			// A leaf whose ancestor product has no name is a malformed tree,
			// not a product to keep unconverted.
			name: "blank product name rejected",
			args: args{
				productID: "FortiOS 7.4.3",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 7.4.3": csaf.NewProductRef("  ", "7.4.3"),
				},
			},
			wantErr: true,
		},
		{
			name: "product_id not in tree map rejected",
			args: args{
				productID: "FortiOS 6.0.0",
				refMap:    map[string]csaf.ProductRef{},
			},
			wantErr: true,
		},
		{
			name: "known product via tree ref with range",
			args: args{
				productID: "FortiOS >=7.0.0|<=7.0.5",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.0.0|<=7.0.5": csaf.NewProductRef("FortiOS", ">=7.0.0|<=7.0.5"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"),
					Range: &ccRangeTypes.Range{
						Type:         ccRangeTypes.RangeTypeFortinetFortiOS,
						GreaterEqual: "7.0.0",
						LessEqual:    "7.0.5",
					},
				},
			}},
		},
		{
			name: "X.Y all versions → train range, wildcard cpe",
			args: args{
				productID: "FortiOS 7.0 all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 7.0 all versions": csaf.NewProductRef("FortiOS", "7.0 all versions"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"),
					Range: &ccRangeTypes.Range{
						Type:         ccRangeTypes.RangeTypeFortinetFortiOS,
						GreaterEqual: "7.0",
						LessThan:     "7.1",
					},
				},
			}},
		},
		{
			// FG-IR-26-180 lists FortiSIEM "6.X all versions": a train with a
			// wildcard last component reads as the train the wildcard spans.
			name: "wildcard train all versions → its train range",
			args: args{
				productID: "FortiSIEM/ 6.X all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiSIEM/ 6.X all versions": csaf.NewProductRef("FortiSIEM", "6.X all versions"),
				},
			},
			want: []criterionTypes.Criterion{
				{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortisiem:*:*:*:*:*:*:*:*"),
						Range: &ccRangeTypes.Range{
							Type:         ccRangeTypes.RangeTypeFortinetFortiSIEM,
							GreaterEqual: "6",
							LessThan:     "7",
						},
					},
				},
				{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        ccTypes.CPE("cpe:2.3:o:fortinet:fortisiem:*:*:*:*:*:*:*:*"),
						Range: &ccRangeTypes.Range{
							Type:         ccRangeTypes.RangeTypeFortinetFortiSIEM,
							GreaterEqual: "6",
							LessThan:     "7",
						},
					},
				},
			},
		},
		{
			name: "two-component wildcard train all versions → its train range",
			args: args{
				productID: "FortiOS 7.0.x all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 7.0.x all versions": csaf.NewProductRef("FortiOS", "7.0.x all versions"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"),
					Range: &ccRangeTypes.Range{
						Type:         ccRangeTypes.RangeTypeFortinetFortiOS,
						GreaterEqual: "7.0",
						LessThan:     "7.1",
					},
				},
			}},
		},
		{
			// "and above" is read before any bound, so its " and " never
			// separates bounds.
			name: "numeric and above ok (numeric product)",
			args: args{
				productID: "FortiOS 7.0.0 and above",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 7.0.0 and above": csaf.NewProductRef("FortiOS", "7.0.0 and above"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"),
					Range: &ccRangeTypes.Range{
						Type:         ccRangeTypes.RangeTypeFortinetFortiOS,
						GreaterEqual: "7.0.0",
					},
				},
			}},
		},
		{
			name: "non-numeric product train range ok",
			args: args{
				productID: "FortiSASE 25.2 all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 25.2 all versions": csaf.NewProductRef("FortiSASE", "25.2 all versions"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortisase:*:*:*:*:*:*:*:*"),
					Range: &ccRangeTypes.Range{
						Type:         ccRangeTypes.RangeTypeFortinetFortiSASE,
						GreaterEqual: "25.2",
						LessThan:     "25.3",
					},
				},
			}},
		},
		{
			// FG-IR-26-268, 269 and 270 list "25.1.a all versions": a milestone
			// read as the X.Y train it sits in, the granularity FortiSASE's
			// bounds keep.
			name: "non-numeric product milestone all versions → its train range",
			args: args{
				productID: "FortiSASE 25.1.a all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 25.1.a all versions": csaf.NewProductRef("FortiSASE", "25.1.a all versions"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortisase:*:*:*:*:*:*:*:*"),
					Range: &ccRangeTypes.Range{
						Type:         ccRangeTypes.RangeTypeFortinetFortiSASE,
						GreaterEqual: "25.1",
						LessThan:     "25.2",
					},
				},
			}},
		},
		{
			name: "non-numeric product whole-product ok",
			args: args{
				productID: "FortiSASE all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE all versions": csaf.NewProductRef("FortiSASE", "all versions"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortisase:*:*:*:*:*:*:*:*"),
				},
			}},
		},
		{
			name: "non-numeric concrete version baked, not a bound",
			args: args{
				productID: "FortiSASE 25.2.a",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 25.2.a": csaf.NewProductRef("FortiSASE", "25.2.a"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortisase:25.2.a:*:*:*:*:*:*:*"),
				},
			}},
		},
		{
			// FG-IR-26-268 and 269 list "26.3.1_a", which the milestone scheme
			// does not parse: baked as the release notes spell it, 26.3.1.a.
			name: "non-numeric product underscore-joined hotfix respelled",
			args: args{
				productID: "FortiSASE 26.3.1_a",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 26.3.1_a": csaf.NewProductRef("FortiSASE", "26.3.1_a"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortisase:26.3.1.a:*:*:*:*:*:*:*"),
				},
			}},
		},
		{
			// The CVRF of FG-IR-26-154 and 270 lists "24.4.b1": baked as the
			// release notes spell it, 24.4.b.1.
			name: "non-numeric product maintenance number joined to its milestone respelled",
			args: args{
				productID: "FortiSASE 24.4.b1",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 24.4.b1": csaf.NewProductRef("FortiSASE", "24.4.b1"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortisase:24.4.b.1:*:*:*:*:*:*:*"),
				},
			}},
		},
		// FortiSASE-Sovereign versions with FortiSASE's milestone-letter scheme
		// (FG-IR-26-227 lists 25.2, 25.3.a, 25.4.a and 26.2.c): its concrete
		// releases parse as milestones and its trains range like FortiSASE's.
		{
			name: "non-numeric Sovereign concrete version baked, not a bound",
			args: args{
				productID: "FortiSASE-Sovereign 25.3.a",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE-Sovereign 25.3.a": csaf.NewProductRef("FortiSASE-Sovereign", "25.3.a"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortisase-sovereign:25.3.a:*:*:*:*:*:*:*"),
				},
			}},
		},
		{
			name: "non-numeric Sovereign train range ok",
			args: args{
				productID: "FortiSASE-Sovereign 25.2 all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE-Sovereign 25.2 all versions": csaf.NewProductRef("FortiSASE-Sovereign", "25.2 all versions"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortisase-sovereign:*:*:*:*:*:*:*:*"),
					Range: &ccRangeTypes.Range{
						Type:         ccRangeTypes.RangeTypeFortinetFortiSASESovereign,
						GreaterEqual: "25.2",
						LessThan:     "25.3",
					},
				},
			}},
		},
		{
			// The milestone train is read for every non-numeric-versioned
			// product, not FortiSASE alone.
			name: "non-numeric Sovereign milestone all versions → its train range",
			args: args{
				productID: "FortiSASE-Sovereign 25.3.a all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE-Sovereign 25.3.a all versions": csaf.NewProductRef("FortiSASE-Sovereign", "25.3.a all versions"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:a:fortinet:fortisase-sovereign:*:*:*:*:*:*:*:*"),
					Range: &ccRangeTypes.Range{
						Type:         ccRangeTypes.RangeTypeFortinetFortiSASESovereign,
						GreaterEqual: "25.3",
						LessThan:     "25.4",
					},
				},
			}},
		},
		{
			name: "non-numeric Sovereign multi-component range → unconvertible",
			args: args{
				productID: "FortiSASE-Sovereign >=25.3.0|<=25.3.5",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE-Sovereign >=25.3.0|<=25.3.5": csaf.NewProductRef("FortiSASE-Sovereign", ">=25.3.0|<=25.3.5"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "product in tree but not whitelisted → unconvertible",
			args: args{
				productID: "FortiNonexistent >=1.0.0|<=2.0.0",
				refMap: map[string]csaf.ProductRef{
					"FortiNonexistent >=1.0.0|<=2.0.0": csaf.NewProductRef("FortiNonexistent", ">=1.0.0|<=2.0.0"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// A product name leaked into the version ("<name> all versions") is a
			// non-numeric train and must be unconvertible, not be widened to whole
			// product.
			name: "leaked product name all versions → unconvertible",
			args: args{
				productID: "FortiOS FortiClient iOS all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiOS FortiClient iOS all versions": csaf.NewProductRef("FortiOS", "FortiClient iOS all versions"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// Nor for a non-numeric-versioned product, whose milestone trains
			// are read.
			name: "non-numeric product leaked product name all versions → unconvertible",
			args: args{
				productID: "FortiSASE FortiClient iOS all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE FortiClient iOS all versions": csaf.NewProductRef("FortiSASE", "FortiClient iOS all versions"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// A wildcard spans a train, not the releases of a concrete one.
			name: "wildcard after a concrete release all versions → unconvertible",
			args: args{
				productID: "FortiOS 7.0.1.X all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 7.0.1.X all versions": csaf.NewProductRef("FortiOS", "7.0.1.X all versions"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "bare wildcard all versions → unconvertible",
			args: args{
				productID: "FortiOS X all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiOS X all versions": csaf.NewProductRef("FortiOS", "X all versions"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// A milestone train is read only for a non-numeric-versioned product.
			name: "numeric product milestone all versions → unconvertible",
			args: args{
				productID: "FortiOS 7.4.a all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 7.4.a all versions": csaf.NewProductRef("FortiOS", "7.4.a all versions"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// Only a numeric X.Y and one milestone letter reads as a train.
			name: "non-numeric product milestone patch all versions → unconvertible",
			args: args{
				productID: "FortiSASE 25.1.a.2 all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 25.1.a.2 all versions": csaf.NewProductRef("FortiSASE", "25.1.a.2 all versions"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric product multi-letter milestone all versions → unconvertible",
			args: args{
				productID: "FortiSASE 25.1.ab all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 25.1.ab all versions": csaf.NewProductRef("FortiSASE", "25.1.ab all versions"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric product milestone of a bare major all versions → unconvertible",
			args: args{
				productID: "FortiSASE 25.a all versions",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 25.a all versions": csaf.NewProductRef("FortiSASE", "25.a all versions"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric lower bound → unconvertible",
			args: args{
				productID: "FortiOS >=25.2.a|<=25.2.5",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=25.2.a|<=25.2.5": csaf.NewProductRef("FortiOS", ">=25.2.a|<=25.2.5"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric upper bound → unconvertible",
			args: args{
				productID: "FortiOS >=25.2.0|<=25.2.c",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=25.2.0|<=25.2.c": csaf.NewProductRef("FortiOS", ">=25.2.0|<=25.2.c"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric and above → unconvertible",
			args: args{
				productID: "FortiOS 25.2.a and above",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 25.2.a and above": csaf.NewProductRef("FortiOS", "25.2.a and above"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "build suffix bound → unconvertible",
			args: args{
				productID: "FortiOS >=7.1-b5955",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.1-b5955": csaf.NewProductRef("FortiOS", ">=7.1-b5955"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric product multi-component range → unconvertible",
			args: args{
				productID: "FortiSASE >=25.2.0|<=25.2.5",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE >=25.2.0|<=25.2.5": csaf.NewProductRef("FortiSASE", ">=25.2.0|<=25.2.5"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric product 3-component and-above → unconvertible",
			args: args{
				productID: "FortiSASE 25.2.0 and above",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 25.2.0 and above": csaf.NewProductRef("FortiSASE", "25.2.0 and above"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// Empty bound after an operator would be silently treated as "no
			// constraint" and over-match.
			name: "empty bound after operator rejected",
			args: args{
				productID: "FortiOS >=7.0.0|<=",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.0.0|<=": csaf.NewProductRef("FortiOS", ">=7.0.0|<="),
				},
			},
			wantErr: true,
		},
		{
			name: "bare operator with no version rejected",
			args: args{
				productID: "FortiOS >",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >": csaf.NewProductRef("FortiOS", ">"),
				},
			},
			wantErr: true,
		},
		{
			// The tree builders trim the expression, so a leaf "FortiOS/ and
			// above" arrives as "and above": an empty lower bound all the same.
			name: "and above with no version, trimmed, rejected",
			args: args{
				productID: "FortiOS and above",
				refMap: map[string]csaf.ProductRef{
					"FortiOS and above": csaf.NewProductRef("FortiOS", "and above"),
				},
			},
			wantErr: true,
		},
		{
			// "and above" with no version before it would yield an empty lower
			// bound (treated as no constraint) → reject.
			name: "and above with no version rejected",
			args: args{
				productID: "FortiOS  and above",
				refMap: map[string]csaf.ProductRef{
					"FortiOS  and above": csaf.NewProductRef("FortiOS", " and above"),
				},
			},
			wantErr: true,
		},
		{
			// Bogus concrete version that BakeVersion would otherwise accept (CPE
			// legal but no scanner reports it) — a silent false-negative.
			name: "bogus concrete version with letter component → unconvertible",
			args: args{
				productID: "FortiOS 7.0.x",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 7.0.x": csaf.NewProductRef("FortiOS", "7.0.x"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "concrete version with leading v → unconvertible",
			args: args{
				productID: "FortiOS v7.0.0",
				refMap: map[string]csaf.ProductRef{
					"FortiOS v7.0.0": csaf.NewProductRef("FortiOS", "v7.0.0"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// A stray non-numeric symbol (and no <> operator) is neither a range
			// nor a valid concrete version, so it falls through to the bake path,
			// where numericBound rejects it.
			name: "concrete version with stray symbol → unconvertible",
			args: args{
				productID: "FortiOS 7.0.0$7.2.1",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 7.0.0$7.2.1": csaf.NewProductRef("FortiOS", "7.0.0$7.2.1"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// A non-numeric-versioned product may bake a single-letter milestone
			// (25.2.a), but an ambiguous multi-char component the comparator can't
			// order (25.1.a10, 25.2.alpha) must be unconvertible, not be baked.
			name: "non-numeric product bogus milestone version → unconvertible",
			args: args{
				productID: "FortiSASE 25.1.a10",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 25.1.a10": csaf.NewProductRef("FortiSASE", "25.1.a10"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// An underscore-joined letter is respelled only for a
			// non-numeric-versioned product, and only after a numeric X.Y.Z.
			name: "numeric product letter-suffixed release → unconvertible",
			args: args{
				productID: "FortiOS 7.4.1_a",
				refMap: map[string]csaf.ProductRef{
					"FortiOS 7.4.1_a": csaf.NewProductRef("FortiOS", "7.4.1_a"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric product multi-letter suffix → unconvertible",
			args: args{
				productID: "FortiSASE 26.3.1_ab",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 26.3.1_ab": csaf.NewProductRef("FortiSASE", "26.3.1_ab"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric product numeric suffix → unconvertible",
			args: args{
				productID: "FortiSASE 26.3.1_1",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 26.3.1_1": csaf.NewProductRef("FortiSASE", "26.3.1_1"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric product suffix on a milestone → unconvertible",
			args: args{
				productID: "FortiSASE 25.1.a_b",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 25.1.a_b": csaf.NewProductRef("FortiSASE", "25.1.a_b"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric product suffix on a four-component release → unconvertible",
			args: args{
				productID: "FortiSASE 26.3.1.2_a",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE 26.3.1.2_a": csaf.NewProductRef("FortiSASE", "26.3.1.2_a"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// A lower bound above the upper bound can never match; reject it
			// instead of emitting a criterion that is silently dead.
			name: "reversed range rejected",
			args: args{
				productID: "FortiOS >=7.2.7|<=7.2.0",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.2.7|<=7.2.0": csaf.NewProductRef("FortiOS", ">=7.2.7|<=7.2.0"),
				},
			},
			wantErr: true,
		},
		{
			// Equal bounds with an exclusive operator admit no version at all
			// (Range.Accept rejects the bound value for gt/lt).
			name: "equal strict bounds rejected",
			args: args{
				productID: "FortiOS >7.2.0|<7.2.0",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >7.2.0|<7.2.0": csaf.NewProductRef("FortiOS", ">7.2.0|<7.2.0"),
				},
			},
			wantErr: true,
		},
		{
			name: "equal bounds with one strict side rejected",
			args: args{
				productID: "FortiOS >7.2.0|<=7.2.0",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >7.2.0|<=7.2.0": csaf.NewProductRef("FortiOS", ">7.2.0|<=7.2.0"),
				},
			},
			wantErr: true,
		},
		{
			// Both sides inclusive: one version, allowed.
			name: "equal inclusive bounds → one-version range",
			args: args{
				productID: "FortiOS >=7.2.0|<=7.2.0",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.2.0|<=7.2.0": csaf.NewProductRef("FortiOS", ">=7.2.0|<=7.2.0"),
				},
			},
			want: []criterionTypes.Criterion{{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*"),
					Range: &ccRangeTypes.Range{
						Type:         ccRangeTypes.RangeTypeFortinetFortiOS,
						GreaterEqual: "7.2.0",
						LessEqual:    "7.2.0",
					},
				},
			}},
		},
		{
			// A repeated side is ambiguous: here the strict lower bound makes the
			// range empty, but the order check reads one field per side.
			name: "two lower bounds of different operators rejected",
			args: args{
				productID: "FortiOS >7.2.7|>=7.2.0|<=7.2.5",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >7.2.7|>=7.2.0|<=7.2.5": csaf.NewProductRef("FortiOS", ">7.2.7|>=7.2.0|<=7.2.5"),
				},
			},
			wantErr: true,
		},
		{
			// A clause this parser does not read makes the row unconvertible
			// wherever it sits, though the rest holds two lower bounds.
			name: "unreadable clause after two lower bounds → unconvertible",
			args: args{
				productID: "FortiOS >=7.0.0|>=7.2.0|!=7.2.3",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.0.0|>=7.2.0|!=7.2.3": csaf.NewProductRef("FortiOS", ">=7.0.0|>=7.2.0|!=7.2.3"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric bound beside a second lower bound → unconvertible",
			args: args{
				productID: "FortiOS >=7.0.a|>=7.2.0",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.0.a|>=7.2.0": csaf.NewProductRef("FortiOS", ">=7.0.a|>=7.2.0"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "unreadable clause before an empty clause → unconvertible",
			args: args{
				productID: "FortiOS >=7.0.0|foo|",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.0.0|foo|": csaf.NewProductRef("FortiOS", ">=7.0.0|foo|"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "empty clause after two bounds rejected",
			args: args{
				productID: "FortiOS >=7.0.0|<=7.0.5|",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.0.0|<=7.0.5|": csaf.NewProductRef("FortiOS", ">=7.0.0|<=7.0.5|"),
				},
			},
			wantErr: true,
		},
		{
			// A lone "|" is empty clauses, which fail as ">=7.0.0|" does.
			name: "lone pipe rejected",
			args: args{
				productID: "FortiOS |",
				refMap: map[string]csaf.ProductRef{
					"FortiOS |": csaf.NewProductRef("FortiOS", "|"),
				},
			},
			wantErr: true,
		},
		{
			// A bound that a non-numeric-versioned product cannot order makes the
			// row unconvertible, even where the bounds compare inverted.
			name: "non-numeric product inverted range with a 3-component bound → unconvertible",
			args: args{
				productID: "FortiSASE >=25.3|<=25.2.1",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE >=25.3|<=25.2.1": csaf.NewProductRef("FortiSASE", ">=25.3|<=25.2.1"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			name: "non-numeric product reversed train range rejected",
			args: args{
				productID: "FortiSASE >=25.3|<=25.2",
				refMap: map[string]csaf.ProductRef{
					"FortiSASE >=25.3|<=25.2": csaf.NewProductRef("FortiSASE", ">=25.3|<=25.2"),
				},
			},
			wantErr: true,
		},
		{
			// Without the one-bound-per-side check, the same operator twice would
			// silently keep only the last value.
			name: "two lower bounds of the same operator rejected",
			args: args{
				productID: "FortiOS >=7.0.0|>=7.2.0|<=7.2.5",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.0.0|>=7.2.0|<=7.2.5": csaf.NewProductRef("FortiOS", ">=7.0.0|>=7.2.0|<=7.2.5"),
				},
			},
			wantErr: true,
		},
		{
			name: "two upper bounds rejected",
			args: args{
				productID: "FortiOS >=7.2.0|<7.2.5|<=7.2.3",
				refMap: map[string]csaf.ProductRef{
					"FortiOS >=7.2.0|<7.2.5|<=7.2.3": csaf.NewProductRef("FortiOS", ">=7.2.0|<7.2.5|<=7.2.3"),
				},
			},
			wantErr: true,
		},
		// Bounds joined with " and " are held to the same checks as "|" ones.
		{
			name: "two lower bounds joined with and rejected",
			args: args{
				productID: "FortiMail >= 7.6.0 and >= 7.6.2",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >= 7.6.0 and >= 7.6.2": csaf.NewProductRef("FortiMail", ">= 7.6.0 and >= 7.6.2"),
				},
			},
			wantErr: true,
		},
		{
			name: "empty bound joined with and rejected",
			args: args{
				productID: "FortiMail >= 7.6.0 and <=",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >= 7.6.0 and <=": csaf.NewProductRef("FortiMail", ">= 7.6.0 and <="),
				},
			},
			wantErr: true,
		},
		{
			name: "reversed range joined with and rejected",
			args: args{
				productID: "FortiMail >= 7.6.6 and <= 7.6.0",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >= 7.6.6 and <= 7.6.0": csaf.NewProductRef("FortiMail", ">= 7.6.6 and <= 7.6.0"),
				},
			},
			wantErr: true,
		},
		{
			name: "bare version joined with and → unconvertible",
			args: args{
				productID: "FortiMail >= 7.6.0 and 7.6.6",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >= 7.6.0 and 7.6.6": csaf.NewProductRef("FortiMail", ">= 7.6.0 and 7.6.6"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// The tree builders trim a trailing " and " to " and": an empty clause, as in ">=7.6.0|".
			name: "and at the end rejected",
			args: args{
				productID: "FortiMail >=7.6.0 and",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >=7.6.0 and": csaf.NewProductRef("FortiMail", ">=7.6.0 and"),
				},
			},
			wantErr: true,
		},
		{
			// A lone "and" is empty clauses, as a lone "|" is.
			name: "lone and rejected",
			args: args{
				productID: "FortiMail and",
				refMap: map[string]csaf.ProductRef{
					"FortiMail and": csaf.NewProductRef("FortiMail", "and"),
				},
			},
			wantErr: true,
		},
		{
			// "and" separates bounds between plain spaces only, so beside a tab
			// it is part of a bound that does not read.
			name: "and between tabs unconvertible",
			args: args{
				productID: "FortiMail >=7.0.0\tand\t<=7.0.5",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >=7.0.0\tand\t<=7.0.5": csaf.NewProductRef("FortiMail", ">=7.0.0\tand\t<=7.0.5"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// Nor is a lone "and" beside a tab a separator: it does not read
			// as a version either.
			name: "lone and beside a tab unconvertible",
			args: args{
				productID: "FortiMail and\t7.0.5",
				refMap: map[string]csaf.ProductRef{
					"FortiMail and\t7.0.5": csaf.NewProductRef("FortiMail", "and\t7.0.5"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
		{
			// Two "and" in a row leave an empty clause between them, as "||"
			// does.
			name: "and and rejected",
			args: args{
				productID: "FortiMail >=7.0.0 and and <=7.0.5",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >=7.0.0 and and <=7.0.5": csaf.NewProductRef("FortiMail", ">=7.0.0 and and <=7.0.5"),
				},
			},
			wantErr: true,
		},
		{
			// The "||" that "and and" stands for.
			name: "double pipe rejected",
			args: args{
				productID: "FortiMail >=7.0.0||<=7.0.5",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >=7.0.0||<=7.0.5": csaf.NewProductRef("FortiMail", ">=7.0.0||<=7.0.5"),
				},
			},
			wantErr: true,
		},
		{
			// An "and" at the start leaves an empty clause as well.
			name: "and at the start rejected",
			args: args{
				productID: "FortiMail and >=7.6.0",
				refMap: map[string]csaf.ProductRef{
					"FortiMail and >=7.6.0": csaf.NewProductRef("FortiMail", "and >=7.6.0"),
				},
			},
			wantErr: true,
		},
		{
			// Mixing the two separators adds a third bound, so a side repeats.
			name: "and mixed with pipe rejected",
			args: args{
				productID: "FortiMail >=7.6.0|<=7.6.6 and <7.6.3",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >=7.6.0|<=7.6.6 and <7.6.3": csaf.NewProductRef("FortiMail", ">=7.6.0|<=7.6.6 and <7.6.3"),
				},
			},
			wantErr: true,
		},
		{
			// " and " separates only between bounds: one with no space around
			// it is part of a bound, which then does not parse.
			name: "and without spaces → unconvertible",
			args: args{
				productID: "FortiMail >=7.6.0and<=7.6.6",
				refMap: map[string]csaf.ProductRef{
					"FortiMail >=7.6.0and<=7.6.6": csaf.NewProductRef("FortiMail", ">=7.6.0and<=7.6.6"),
				},
			},
			wantErr:           true,
			wantUnconvertible: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := csaf.ToCriterions(tt.args.productID, tt.args.refMap)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ToCriterions(%q) error = %v, wantErr %v", tt.args.productID, err, tt.wantErr)
			}
			if tt.wantErr {
				if got := csaf.IsUnconvertible(err); got != tt.wantUnconvertible {
					t.Errorf("ToCriterions(%q) error = %v, unconvertible %v, want %v", tt.args.productID, err, got, tt.wantUnconvertible)
				}
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("ToCriterions(%q) (-want +got):\n%s", tt.args.productID, diff)
			}
		})
	}
}
