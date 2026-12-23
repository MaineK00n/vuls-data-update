package oval_test

import (
	"encoding/json/v2"
	"encoding/xml"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/debian/oval"
)

// TestMetadata reads a definition's metadata with the debian element Debian
// adds at its end, and writes it to JSON with nothing lost.
func TestMetadata(t *testing.T) {
	tests := []struct {
		name     string
		metadata string
		want     string
	}{
		{
			name: "debian",
			metadata: `<metadata>
					<title>EXSA-2025:0001: example security update (Important)</title>
					<debian>
						<moreinfo>An example.</moreinfo>
						<dsa>DSA-5000-1</dsa>
						<date>2025-01-01</date>
					</debian>
				</metadata>`,
			want: `{
				"title": "EXSA-2025:0001: example security update (Important)",
				"debian": {
					"moreinfo": "An example.",
					"dsa": "DSA-5000-1",
					"date": "2025-01-01"
				}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v oval.Metadata
			if err := xml.Unmarshal([]byte(tt.metadata), &v); err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := json.Marshal(v)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}

			var wantAny, gotAny any
			if err := json.Unmarshal([]byte(tt.want), &wantAny); err != nil {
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
