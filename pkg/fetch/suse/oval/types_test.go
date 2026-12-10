package oval_test

import (
	"encoding/json/v2"
	"encoding/xml"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/suse/oval"
)

// TestMetadata reads a definition's metadata with the advisory SUSE adds at its
// end, every element and attribute of it set, and writes it to JSON with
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
						<issued date="2025-01-01"/>
						<updated date="2025-01-02"/>
						<cve href="https://example.com/CVE-2025-0001" impact="important" cvss3="6.1/CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N" cvss4="5.1/CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N">CVE-2025-0001</cve>
						<bugzilla href="https://bugzilla.example.com/1" id="1">CVE-2025-0001 example: cross-site scripting</bugzilla>
						<affected_cpe_list><cpe>cpe:/o:example:linux:9</cpe></affected_cpe_list>
					</advisory>
				</metadata>`,
			want: `{
				"title": "EXSA-2025:0001: example security update (Important)",
				"advisory": {
					"from": "security@example.com",
					"severity": "Important",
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
							"impact": "important",
							"cvss3": "6.1/CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
							"cvss4": "5.1/CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N"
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
