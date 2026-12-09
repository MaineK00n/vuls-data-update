package csaf_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/paloalto/csaf"
)

// TestCSAF reads a document with what Palo Alto Networks writes against CSAF,
// and writes it back with nothing lost.
func TestCSAF(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{
			name: "CVSS v4.0 in scores, CVSS v2.0 metrics in CVSS v3, threat description",
			doc: `{
				"document": {
					"category": "csaf_security_advisory",
					"csaf_version": "2.0",
					"publisher": {"category": "vendor", "contact_details": "psirt@paloaltonetworks.com", "name": "Palo Alto Networks Product Security Incident Response Team (PSIRT)", "namespace": "https://security.paloaltonetworks.com"},
					"title": "Example",
					"tracking": {
						"current_release_date": "2025-03-12T16:00:00.000Z",
						"id": "CVE-2025-0001",
						"initial_release_date": "2025-03-12T16:00:00.000Z",
						"revision_history": [{"date": "2025-03-12T16:00:00.000Z", "number": "1.0.0", "summary": "Initial publication"}],
						"status": "final",
						"version": "1.0.0"
					}
				},
				"vulnerabilities": [{
					"cve": "CVE-2025-0001",
					"scores": [{
						"cvss_v3": {"accessComplexity": "LOW", "accessVector": "NETWORK", "authentication": "NONE", "baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", "version": "3.1"},
						"cvss_v4": {"baseScore": 8.2, "baseSeverity": "HIGH", "threatScore": 4.6, "threatSeverity": "MEDIUM", "vectorString": "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N/E:U", "version": "4.0"},
						"products": ["PAN-OS 11.2.0"]
					}],
					"threats": [{"category": "impact", "description": "A denial of service.", "details": "Denial of service"}]
				}]
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var doc csaf.CSAF
			if err := json.Unmarshal([]byte(tt.doc), &doc, json.RejectUnknownMembers(true)); err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := json.Marshal(doc)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}

			var wantAny, gotAny any
			if err := json.Unmarshal([]byte(tt.doc), &wantAny); err != nil {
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
