package csaf_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/csaf"
)

// TestCSAF reads a document with what Microsoft writes against CSAF, and
// writes it back with nothing lost.
func TestCSAF(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{
			name: "environmentalScore, misspelled",
			doc: `{
				"document": {
					"category": "csaf_vex",
					"csaf_version": "2.0",
					"publisher": {"category": "vendor", "contact_details": "secure@microsoft.com", "name": "Microsoft Security Response Center", "namespace": "https://msrc.microsoft.com"},
					"title": "Example",
					"tracking": {
						"current_release_date": "2025-04-08T07:00:00.000Z",
						"id": "msrc_CVE-2025-0001",
						"initial_release_date": "2025-04-08T07:00:00.000Z",
						"revision_history": [{"date": "2025-04-08T07:00:00.000Z", "number": "1.0", "summary": "Information published."}],
						"status": "final",
						"version": "1.0"
					}
				},
				"vulnerabilities": [{
					"cve": "CVE-2025-0001",
					"scores": [{
						"cvss_v3": {"attackVector": "NETWORK", "baseScore": 6.5, "baseSeverity": "MEDIUM", "environmentalsScore": 0, "temporalScore": 5.7, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N/E:U/RL:O/RC:C", "version": "3.1"},
						"products": ["11926"]
					}]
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
