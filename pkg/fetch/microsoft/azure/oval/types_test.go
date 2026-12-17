package oval_test

import (
	"encoding/json/v2"
	"encoding/xml"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/azure/oval"
)

// TestMetadata reads a definition's metadata with every element Microsoft adds
// at its end, and writes it to JSON with nothing lost.
func TestMetadata(t *testing.T) {
	tests := []struct {
		name     string
		metadata string
		want     string
	}{
		{
			name: "metadata",
			metadata: `<metadata>
					<title>EXSA-2025:0001: example security update (Important)</title>
					<patchable>true</patchable>
					<advisory_date>2025-01-01T00:00:00Z</advisory_date>
					<advisory_id>1-1</advisory_id>
					<severity>High</severity>
				</metadata>`,
			want: `{
				"title": "EXSA-2025:0001: example security update (Important)",
				"patchable": "true",
				"advisory_date": "2025-01-01T00:00:00Z",
				"advisory_id": "1-1",
				"severity": "High"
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

// TestGenerator reads a generator with the content_version element Microsoft
// adds at its end, and writes it to JSON with nothing lost.
func TestGenerator(t *testing.T) {
	tests := []struct {
		name      string
		generator string
		want      string
	}{
		{
			name: "content_version",
			generator: `<generator xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5">
					<oval:product_name>Example OVAL Generator</oval:product_name>
					<oval:schema_version>5.11.2</oval:schema_version>
					<oval:timestamp>2025-01-02T03:04:05</oval:timestamp>
					<content_version>2025-01-02T03:04:05</content_version>
				</generator>`,
			want: `{
				"product_name": "Example OVAL Generator",
				"schema_version": [
					{
						"text": "5.11.2"
					}
				],
				"timestamp": "2025-01-02T03:04:05",
				"content_version": "2025-01-02T03:04:05"
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v oval.Generator
			if err := xml.Unmarshal([]byte(tt.generator), &v); err != nil {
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
