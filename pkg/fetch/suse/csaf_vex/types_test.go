package csaf_vex_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/suse/csaf_vex"
)

// TestCSAF reads a document with what SUSE writes against CSAF, and writes it
// back with nothing lost.
func TestCSAF(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{
			name: "known affected with a space",
			doc: `{
				"document": {
					"category": "csaf_vex",
					"csaf_version": "2.0",
					"publisher": {"category": "vendor", "contact_details": "https://www.suse.com/support/security/contact/", "name": "SUSE Product Security Team", "namespace": "https://www.suse.com/"},
					"title": "CVE-2013-0398",
					"tracking": {
						"current_release_date": "2023-02-15T05:42:13Z",
						"generator": {"date": "2023-02-15T05:42:13Z", "engine": {"name": "cve-database.git:bin/generate-csaf-vex.pl", "version": "1"}},
						"id": "CVE-2013-0398",
						"initial_release_date": "2023-02-15T05:42:13Z",
						"revision_history": [{"date": "2023-02-15T05:42:13Z", "number": "2", "summary": "Current version"}],
						"status": "interim",
						"version": "2"
					}
				},
				"vulnerabilities": [{
					"cve": "CVE-2013-0398",
					"product_status": {
						"known affected": ["HPE Helion OpenStack 8:java-1_7_0-openjdk"],
						"known_affected": ["HPE Helion OpenStack 8:java-1_7_0-openjdk-demo"]
					},
					"threats": [{"category": "impact", "details": "important"}]
				}]
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var doc csaf_vex.CSAF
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
