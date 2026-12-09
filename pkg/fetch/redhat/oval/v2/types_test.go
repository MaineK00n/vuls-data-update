package v2_test

import (
	"encoding/json/v2"
	"encoding/xml"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/oval/v2"
)

// TestMetadata reads a definition's metadata with the advisory Red Hat adds at
// its end, every element and attribute of it set, and writes it to JSON with
// nothing lost.
func TestMetadata(t *testing.T) {
	tests := []struct {
		name     string
		metadata string
		want     string
	}{
		{
			name: "advisory",
			metadata: `<metadata>
					<title>EXSA-2025:0001: example security update (Important)</title>
					<advisory from="security@example.com">
						<severity>Important</severity>
						<rights>Copyright 2025 Example</rights>
						<issued date="2025-01-01"/>
						<updated date="2025-01-02"/>
						<cve href="https://example.com/CVE-2025-0001" public="20250101" impact="important" cwe="CWE-79" cvss2="5.0/AV:N/AC:L/Au:N/C:N/I:P/A:N" cvss3="6.1/CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N">CVE-2025-0001</cve>
						<bugzilla href="https://bugzilla.example.com/1" id="1">CVE-2025-0001 example: cross-site scripting</bugzilla>
						<affected><resolution state="Affected"><component>example</component></resolution></affected>
						<affected_cpe_list><cpe>cpe:/o:example:linux:9</cpe></affected_cpe_list>
					</advisory>
				</metadata>`,
			want: `{
				"title": "EXSA-2025:0001: example security update (Important)",
				"advisory": {
					"from": "security@example.com",
					"severity": "Important",
					"rights": "Copyright 2025 Example",
					"issued": {
						"date": "2025-01-01"
					},
					"updated": {
						"date": "2025-01-02"
					},
					"cve": [
						{
							"text": "CVE-2025-0001",
							"href": "https://example.com/CVE-2025-0001",
							"public": "20250101",
							"impact": "important",
							"cwe": "CWE-79",
							"cvss2": "5.0/AV:N/AC:L/Au:N/C:N/I:P/A:N",
							"cvss3": "6.1/CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
						}
					],
					"bugzilla": [
						{
							"text": "CVE-2025-0001 example: cross-site scripting",
							"href": "https://bugzilla.example.com/1",
							"id": "1"
						}
					],
					"affected": {
						"resolution": [
							{
								"state": "Affected",
								"component": [
									"example"
								]
							}
						]
					},
					"affected_cpe_list": {
						"cpe": [
							"cpe:/o:example:linux:9"
						]
					}
				}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var v v2.Metadata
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

// TestGenerator reads a generator with the content_version element Red Hat adds
// at its end, and writes it to JSON with nothing lost.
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
			var v v2.Generator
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
