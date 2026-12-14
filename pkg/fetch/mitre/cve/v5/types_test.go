package v5_test

import (
	"encoding/json/v2"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	cveTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cve"
	v5 "github.com/MaineK00n/vuls-data-update/pkg/fetch/mitre/cve/v5"
)

// TestCVE reads records with what CNAs write against the CVE Record Format,
// and writes them back as the CVE List holds them: a container keeps its x_
// members and skips any other member the format does not name.
func TestCVE(t *testing.T) {
	tests := []struct {
		name   string
		record string
		want   string
	}{
		{
			name: "what CNAs write against the format",
			record: `{
				"dataType": "CVE_RECORD",
				"dataVersion": "5.1",
				"cveMetadata": {"cveId": "CVE-2025-0001", "assignerOrgId": "00000000-0000-4000-8000-000000000001", "state": "PUBLISHED"},
				"containers": {
					"cna": {
						"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000001"},
						"affected": [
							{"vendor": "Example", "product": "Example", "defaultStatus": "unaffected", "cpes": ["cpe:2.3:a:example:example:*:*:*:*:*:*:*:*"]},
							{"vendor": "Example", "product": "Example Desktop", "defaultStatus": "affected", "cpe": ["cpe:2.3:a:example:example_desktop:2025:*:*:*:*:*:*:*"], "x_edition": "LTS", "x_SWEdition": {"name": "LTS"}}
						],
						"cpeApplicability": [{
							"operator": "AND",
							"nodes": [
								{"operator": "OR", "negate": false, "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:example:example_desktop:2025:*:*:*:*:*:*:*"}]},
								{"operator": "OR", "negated": false, "cpeMatch": [{"vulnerable": false, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*"}]}
							]
						}],
						"x_generator": {"engine": "Vulnogram 0.2.0"}
					},
					"adp": [{"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000005"}, "x_adpType": "supplier"}]
				}
			}`,
		},
		{
			name: "empty x_ members of a product are kept",
			record: `{
				"dataType": "CVE_RECORD",
				"dataVersion": "5.1",
				"cveMetadata": {"cveId": "CVE-2025-0003", "assignerOrgId": "00000000-0000-4000-8000-000000000001", "state": "PUBLISHED"},
				"containers": {
					"cna": {
						"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000001"},
						"affected": [{"vendor": "Example", "product": "Example", "defaultStatus": "affected", "x_edition": "", "x_SWEdition": {}}]
					}
				}
			}`,
		},
		{
			name: "other members of a container are skipped",
			record: `{
				"dataType": "CVE_RECORD",
				"dataVersion": "5.1",
				"cveMetadata": {"cveId": "CVE-2025-0002", "assignerOrgId": "00000000-0000-4000-8000-000000000001", "state": "PUBLISHED"},
				"containers": {
					"cna": {"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000001"}, "notInFormat": true, "x_with.dot": 1, "X_upper": 2, "x_kept": 3}
				}
			}`,
			want: `{
				"dataType": "CVE_RECORD",
				"dataVersion": "5.1",
				"cveMetadata": {"cveId": "CVE-2025-0002", "assignerOrgId": "00000000-0000-4000-8000-000000000001", "state": "PUBLISHED"},
				"containers": {
					"cna": {"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000001"}, "x_kept": 3}
				}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var record v5.CVE
			if err := json.Unmarshal([]byte(tt.record), &record, json.RejectUnknownMembers(true)); err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := json.Marshal(record)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}

			want := tt.want
			if want == "" {
				want = tt.record
			}
			var wantAny, gotAny any
			if err := json.Unmarshal([]byte(want), &wantAny); err != nil {
				t.Fatal("unexpected error:", err)
			}
			if err := json.Unmarshal(got, &gotAny); err != nil {
				t.Fatal("unexpected error:", err)
			}
			if diff := cmp.Diff(wantAny, gotAny); diff != "" {
				t.Errorf("(-expected +got):\n%s", diff)
			}
		})
	}
}

// TestFields shows that CVE, CNA and Product, written out rather than
// embedded, have the fields of the format's record, container and product in
// their order, so that they read what those read and write it in the same
// order. Only the types of the members that lead to what CNAs write differ:
// containers in the record, and affected and cpeApplicability in the
// container. The fields added to hold what CNAs write in a product come after
// the format's.
func TestFields(t *testing.T) {
	fields := func(typ reflect.Type, replaced, added []string) []string {
		fs := make([]string, 0, typ.NumField())
		for i := range typ.NumField() {
			f := typ.Field(i)
			ft := f.Type.String()
			switch {
			case slices.Contains(added, f.Name):
				fs = append(fs, fmt.Sprintf("%s added", f.Name))
				continue
			case slices.Contains(replaced, f.Name):
				ft = "replaced"
			}
			fs = append(fs, fmt.Sprintf("%s %s `%s`", f.Name, ft, f.Tag))
		}
		return fs
	}

	tests := []struct {
		name     string
		format   reflect.Type
		fetcher  reflect.Type
		replaced []string
		added    []string
	}{
		{
			name:     "CVE",
			format:   reflect.TypeFor[cveTypes.CVE](),
			fetcher:  reflect.TypeFor[v5.CVE](),
			replaced: []string{"Containers"},
		},
		{
			name:     "CNA",
			format:   reflect.TypeFor[cveTypes.CNA](),
			fetcher:  reflect.TypeFor[v5.CNA](),
			replaced: []string{"Affected", "CPEApplicability"},
		},
		{
			name:    "Product",
			format:  reflect.TypeFor[cveTypes.Product](),
			fetcher: reflect.TypeFor[v5.Product](),
			added:   []string{"CPE", "XEdition", "XSWEdition"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := fields(tt.format, tt.replaced, nil)
			for _, name := range tt.added {
				want = append(want, fmt.Sprintf("%s added", name))
			}
			if diff := cmp.Diff(want, fields(tt.fetcher, tt.replaced, tt.added)); diff != "" {
				t.Errorf("(-expected +got):\n%s", diff)
			}
		})
	}
}
