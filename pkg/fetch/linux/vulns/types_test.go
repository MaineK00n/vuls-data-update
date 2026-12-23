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
	fields := func(typ reflect.Type, replaced, added []string) []string {
		fs := make([]string, 0, typ.NumField())
		for i := range typ.NumField() {
			f := typ.Field(i)
			switch {
			case slices.Contains(added, f.Name):
				continue
			case slices.Contains(replaced, f.Name):
				fs = append(fs, fmt.Sprintf("%s replaced", f.Name))
			default:
				fs = append(fs, fmt.Sprintf("%s %s `%s`", f.Name, f.Type, f.Tag))
			}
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
			added:    []string{"CveID"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(fields(tt.format, tt.replaced, nil), fields(tt.fetcher, tt.replaced, tt.added)); diff != "" {
				t.Errorf("(-expected +got):\n%s", diff)
			}
		})
	}
}

// TestCVEMetadata checks that cveMetadata is written as the kernel CNA writes
// it, whichever form its serial has and whichever spelling its cveId has, and
// that ID gives the CVE ID from either spelling.
func TestCVEMetadata(t *testing.T) {
	tests := []struct {
		name   string
		in     string
		want   string
		wantID string
	}{
		{
			name:   "serial as a number",
			in:     `{"cveId":"CVE-2025-21866","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":1,"state":"PUBLISHED"}`,
			want:   `{"cveId":"CVE-2025-21866","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":1,"state":"PUBLISHED"}`,
			wantID: "CVE-2025-21866",
		},
		{
			name:   "serial as a string, with cveId spelled cveID",
			in:     `{"cveID":"CVE-2024-26848","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":"1","state":"REJECTED"}`,
			want:   `{"cveID":"CVE-2024-26848","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":"1","state":"REJECTED"}`,
			wantID: "CVE-2024-26848",
		},
		{
			name:   "both spellings, ID from cveId",
			in:     `{"cveId":"CVE-2024-26848","cveID":"CVE-2024-26849","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","state":"REJECTED"}`,
			want:   `{"cveId":"CVE-2024-26848","cveID":"CVE-2024-26849","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","state":"REJECTED"}`,
			wantID: "CVE-2024-26848",
		},
		{
			name:   "no serial",
			in:     `{"cveId":"CVE-2023-52441","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","state":"PUBLISHED"}`,
			want:   `{"cveId":"CVE-2023-52441","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","state":"PUBLISHED"}`,
			wantID: "CVE-2023-52441",
		},
		{
			name:   "empty serial is kept",
			in:     `{"cveId":"CVE-2023-52441","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":"","state":"PUBLISHED"}`,
			want:   `{"cveId":"CVE-2023-52441","assignerOrgId":"416baaa9-dc9f-4396-8d5f-8c081fb06d67","serial":"","state":"PUBLISHED"}`,
			wantID: "CVE-2023-52441",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var m vulns.CVEMetadata
			if err := json.Unmarshal([]byte(tt.in), &m); err != nil {
				t.Fatal("unexpected error:", err)
			}
			if got := m.ID(); got != tt.wantID {
				t.Errorf("ID() = %q, want %q", got, tt.wantID)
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
