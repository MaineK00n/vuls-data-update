package csaf_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/csaf"
)

// TestCSAF reads a document with every member it names known to CSAF, and
// writes it back with nothing lost.
func TestCSAF(t *testing.T) {
	tests := []struct {
		name string
		doc  string
	}{
		{
			name: "CSAF 2.0, with what sources write against it",
			doc: `{
				"document": {
					"category": "csaf_vex",
					"csaf_version": "2.0",
					"publisher": {"category": "vendor", "contact_details": "psirt@example.com", "name": "Example", "namespace": "https://example.com"},
					"title": "Example VEX",
					"tracking": {
						"current_release_date": "2025-01-02T00:00:00.000Z",
						"id": "EX-2025-0002",
						"initial_release_date": "2025-01-01T00:00:00.000Z",
						"revision_history": [{"date": "2025-01-01T00:00:00.000Z", "number": "1", "summary": "Initial"}],
						"status": "final",
						"version": "1"
					}
				},
				"product_tree": {
					"full_product_names": [{"name": "Example 2.0", "product_id": "P2", "product_identification_helper": {"model_numbers": ["M-2"], "purl": "pkg:generic/example@2.0"}}],
					"relationships": [{"category": "default_component_of", "full_product_name": {"name": "Lib in Example 2.0", "product_id": "L-P2"}, "product_reference": "L", "relates_to_product_reference": "P2"}]
				},
				"vulnerabilities": [{
					"cve": "CVE-2025-0002",
					"cwe": {"id": "CWE-79", "name": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')"},
					"involvements": [{"party": "vendor", "status": "completed"}],
					"product_status": {"known affected": ["L-P2"], "known_affected": ["P2"]},
					"release_date": "2025-01-01T00:00:00.000Z",
					"scores": [{
						"cvss_v2": {"baseScore": 4.3, "environmentalScore": 3.2, "temporalScore": 3.6, "vectorString": "AV:N/AC:M/Au:N/C:N/I:P/A:N/E:F/RL:OF/RC:C/CDP:L/TD:H/CR:L/IR:M/AR:L", "version": "2.0"},
						"cvss_v3": {"accessVector": "NETWORK", "baseScore": 6.1, "baseSeverity": "MEDIUM", "environmentalsScore": 0.0, "exploitCodeMaturity": "PROOF_OF_CONCEPT", "temporalScore": 5.5, "temporalSeverity": "MEDIUM", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/E:P", "version": "3.1"},
						"cvss_v4": {"baseScore": 5.1, "baseSeverity": "MEDIUM", "threatScore": 2.1, "threatSeverity": "LOW", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N/E:U", "version": "4.0"},
						"products": ["P2"]
					}],
					"threats": [{"category": "impact", "description": "Cross-site scripting in the web UI.", "details": ""}]
				}]
			}`,
		},
		{
			name: "CSAF 2.1",
			doc: `{
				"$schema": "https://docs.oasis-open.org/csaf/csaf/v2.1/schema/csaf.json",
				"document": {
					"category": "csaf_security_advisory",
					"csaf_version": "2.1",
					"distribution": {"sharing_group": {"id": "00000000-0000-0000-0000-000000000000", "name": "Public"}, "tlp": {"label": "CLEAR"}},
					"involvement": {
						"actions": [{
							"acting_entity_refs": ["EID-vendor"],
							"action_id": "fix-1",
							"category": "fix_release",
							"date": "2025-01-02T00:00:00.000Z",
							"dl_vuln_ids": ["VULN-1"],
							"product_ids": ["P1"],
							"receiving_entity_refs": ["EGID-users"],
							"status": "completed"
						}],
						"entities": [{"category": "vendor", "contact": {"email": "psirt@example.com"}, "entity_id": "EID-vendor", "name": "Example"}],
						"entity_groups": [{"entity_group_id": "EGID-users", "entity_ids": ["EID-a", "EID-b"], "name": "Users"}]
					},
					"lang": "en",
					"license_expression": "CC-BY-4.0",
					"notes": [{"category": "summary", "product_ids": ["P1"], "text": "A note on one product."}],
					"publisher": {"category": "multiplier", "contact": {"url": "https://example.com/psirt"}, "name": "Example", "namespace": "https://example.com"},
					"title": "Example advisory",
					"tracking": {
						"current_release_date": "2025-01-02T00:00:00.000Z",
						"id": "EX-2025-0001",
						"initial_release_date": "2025-01-01T00:00:00.000Z",
						"revision_history": [{"date": "2025-01-01T00:00:00.000Z", "number": "1", "summary": "Initial"}],
						"status": "final",
						"version": "1"
					},
					"x_extensions": [{"$schema": "https://example.com/extension.json", "category": "supplementary", "content": {"kept": ["as", 1, true, null]}, "critical": false}]
				},
				"product_tree": {
					"branches": [{
						"branches": [{
							"category": "product_version",
							"name": "1.0",
							"product": {
								"name": "Example 1.0",
								"product_id": "P1",
								"product_identification_helper": {"model_numbers": ["M-1"], "purls": ["pkg:generic/example@1.0"]},
								"x_extensions": [{"$schema": "https://example.com/extension.json", "category": "essential", "content": {}, "critical": true}]
							}
						}],
						"category": "platform",
						"name": "Example"
					}],
					"product_paths": [{
						"beginning_product_reference": "P1",
						"full_product_name": {"name": "Example 1.0 on Host", "product_id": "P1-H"},
						"subpaths": [{"category": "installed_on", "next_product_reference": "H"}]
					}]
				},
				"vulnerabilities": [{
					"cve": "CVE-2025-0001",
					"cwes": [{"id": "CWE-79", "name": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')", "version": "4.16"}],
					"disclosure_date": "2025-01-01T00:00:00.000Z",
					"dl_vuln_id": "VULN-1",
					"first_known_exploitation_dates": [{"date": "2025-01-02T00:00:00.000Z", "exploitation_date": "2024-12-31T00:00:00.000Z", "product_ids": ["P1"]}],
					"ids": [{"product_ids": ["P1"], "system_name": "Example Bug Tracker", "text": "BUG-1"}],
					"metrics": [{
						"content": {
							"cvss_v3": {"baseScore": 6.1, "baseSeverity": "MEDIUM", "environmentalScore": 6.1, "environmentalSeverity": "MEDIUM", "modifiedScope": "CHANGED", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N/MS:C", "version": "3.1"},
							"cvss_v4": {"Automatable": "YES", "baseScore": 5.1, "baseSeverity": "MEDIUM", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N/AU:Y", "version": "4.0"},
							"epss": {"percentile": "0.5", "probability": "0.01", "timestamp": "2025-01-02T00:00:00.000Z"},
							"qualitative_severity_rating": "medium",
							"ssvc_v2": {
								"schemaVersion": "2.0.0",
								"selections": [{"key": "E", "namespace": "ssvc", "values": [{"key": "P", "name": "Public PoC"}], "version": "1.1.0"}],
								"target_ids": ["CVE-2025-0001"],
								"timestamp": "2025-01-02T00:00:00.000Z"
							}
						},
						"products": ["P1"],
						"source": "https://example.com/scores"
					}],
					"product_status": {"known_affected": ["P1"], "unknown": ["P2"]},
					"x_extensions": [{"$schema": "https://example.com/extension.json", "category": "significant", "content": {"a": 1}, "critical": false}]
				}],
				"x_extensions": [{"$schema": "https://example.com/extension.json", "category": "significant", "content": "text", "critical": false}]
			}`,
		},
		{
			// Only the document is required, and a product tree holds at least
			// one member, so a document without one gets no empty product_tree.
			name: "CSAF 2.0, with nothing but the document",
			doc: `{
				"document": {
					"category": "csaf_vex",
					"csaf_version": "2.0",
					"publisher": {"category": "vendor", "contact_details": "psirt@example.com", "name": "Example", "namespace": "https://example.com"},
					"title": "Example VEX of a vulnerability no product has",
					"tracking": {
						"current_release_date": "2025-01-02T00:00:00.000Z",
						"id": "EX-2025-0003",
						"initial_release_date": "2025-01-01T00:00:00.000Z",
						"revision_history": [{"date": "2025-01-01T00:00:00.000Z", "number": "1", "summary": "Initial"}],
						"status": "final",
						"version": "1"
					}
				}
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
