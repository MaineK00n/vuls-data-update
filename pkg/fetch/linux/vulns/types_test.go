package vulns_test

import (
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
