package oval_test

import (
	"encoding/json/v2"
	"encoding/xml"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/alma/oval"
)

// TestMetadata reads a definition's metadata with the advisory AlmaLinux adds
// at its end, every element and attribute of it set, and writes it to JSON with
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
						<cve href="https://example.com/CVE-2025-0001" public="20250101" impact="important" cwe="CWE-79" cvss3="6.1/CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N">CVE-2025-0001</cve>
						<bugzilla href="https://bugzilla.example.com/1" id="1">CVE-2025-0001 example: cross-site scripting</bugzilla>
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
