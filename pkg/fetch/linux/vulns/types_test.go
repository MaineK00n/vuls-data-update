package vulns_test

import (
	"encoding/json/v2"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	cveTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cve"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/linux/vulns"
)

// TestRecord checks that Record and CVEMetadata, written out for the members
// the kernel CNA writes against the format, otherwise have the fields of the
// format's types, in the same order.
func TestRecord(t *testing.T) {
	fields := func(typ reflect.Type, replaced []string) []string {
		fs := make([]string, 0, typ.NumField())
		for i := range typ.NumField() {
			f := typ.Field(i)
			if slices.Contains(replaced, f.Name) {
				fs = append(fs, fmt.Sprintf("%s replaced", f.Name))
				continue
			}
			fs = append(fs, fmt.Sprintf("%s %s `%s`", f.Name, f.Type, f.Tag))
		}
		return fs
	}

	tests := []struct {
		name     string
		format   reflect.Type
		fetcher  reflect.Type
		replaced []string
	}{
		{
			name:     "Record",
			format:   reflect.TypeFor[cveTypes.CVE](),
			fetcher:  reflect.TypeFor[vulns.Record](),
			replaced: []string{"CVEMetadata"},
		},
		{
			name:     "CVEMetadata",
			format:   reflect.TypeFor[cveTypes.CVEMetadata](),
			fetcher:  reflect.TypeFor[vulns.CVEMetadata](),
			replaced: []string{"CVEID", "Serial"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(fields(tt.format, tt.replaced), fields(tt.fetcher, tt.replaced)); diff != "" {
				t.Errorf("(-expected +got):\n%s", diff)
			}
		})
	}
}

// TestCVEMetadata checks that cveMetadata is written as the kernel CNA writes
// it, whichever form its serial has, and with cveId under its format name.
func TestCVEMetadata(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "serial as a number",
			in:   `{"cveId":"CVE-2025-21866","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":1,"state":"PUBLISHED"}`,
			want: `{"cveId":"CVE-2025-21866","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":1,"state":"PUBLISHED"}`,
		},
		{
			name: "serial as a string, with cveId spelled cveID",
			in:   `{"cveID":"CVE-2024-26848","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":"1","state":"REJECTED"}`,
			want: `{"cveId":"CVE-2024-26848","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":"1","state":"REJECTED"}`,
		},
		{
			name: "no serial",
			in:   `{"cveId":"CVE-2023-52441","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","state":"PUBLISHED"}`,
			want: `{"cveId":"CVE-2023-52441","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","state":"PUBLISHED"}`,
		},
		{
			name: "empty serial is kept",
			in:   `{"cveId":"CVE-2023-52441","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":"","state":"PUBLISHED"}`,
			want: `{"cveId":"CVE-2023-52441","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":"","state":"PUBLISHED"}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m vulns.CVEMetadata
			if err := json.Unmarshal([]byte(tt.in), &m); err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := json.Marshal(m)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			if diff := cmp.Diff(tt.want, string(got)); diff != "" {
				t.Errorf("(-expected +got):\n%s", diff)
			}
		})
	}
}
