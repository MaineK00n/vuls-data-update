package oval_test

import (
	"encoding/json/v2"
	"encoding/xml"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/oval"
)

// TestMetadata reads a definition's metadata with the advisory Ubuntu adds at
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
						<cve href="https://example.com/CVE-2025-0001" public="20250101" priority="medium" severity="medium" cvss_score="6.1" cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" cvss_severity="medium" usns="7000-1" test_ref="oval:com.example:tst:1">CVE-2025-0001</cve>
						<bug>https://launchpad.net/bugs/1</bug>
						<ref>https://example.com/ref</ref>
						<public_date>2025-01-01</public_date>
						<public_date_at_usn>2025-01-01</public_date_at_usn>
						<crd>2025-01-01</crd>
						<assigned_to>someone</assigned_to>
						<discovered_by>someone</discovered_by>
						<discoverd_by>someone</discoverd_by>
						<component>main</component>
						<current_version>1.0-1</current_version>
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
					"cve": [
						{
							"text": "CVE-2025-0001",
							"href": "https://example.com/CVE-2025-0001",
							"public": "20250101",
							"priority": "medium",
							"severity": "medium",
							"cvss_score": "6.1",
							"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
							"cvss_severity": "medium",
							"usns": "7000-1",
							"test_ref": "oval:com.example:tst:1"
						}
					],
					"bug": [
						"https://launchpad.net/bugs/1"
					],
					"ref": [
						"https://example.com/ref"
					],
					"public_date": "2025-01-01",
					"public_date_at_usn": "2025-01-01",
					"crd": "2025-01-01",
					"assigned_to": "someone",
					"discovered_by": "someone",
					"discoverd_by": "someone",
					"component": "main",
					"current_version": "1.0-1"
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

// TestGenerator reads a generator with the terms_of_use element Ubuntu adds at
// its end, and writes it to JSON with nothing lost.
func TestGenerator(t *testing.T) {
	tests := []struct {
		name      string
		generator string
		want      string
	}{
		{
			name: "terms_of_use",
			generator: `<generator xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5">
					<oval:product_name>Example OVAL Generator</oval:product_name>
					<oval:schema_version>5.11.2</oval:schema_version>
					<oval:timestamp>2025-01-02T03:04:05</oval:timestamp>
					<terms_of_use>Copyright Example</terms_of_use>
				</generator>`,
			want: `{
				"product_name": "Example OVAL Generator",
				"schema_version": [
					{
						"text": "5.11.2"
					}
				],
				"timestamp": "2025-01-02T03:04:05",
				"terms_of_use": "Copyright Example"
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
