package openvex_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/openvex"
)

// TestVEX reads a document with every member of the OpenVEX schema, and one
// of Ubuntu's older shape, and writes each back with nothing lost.
func TestVEX(t *testing.T) {
	tests := []struct {
		name     string
		document string
	}{
		{
			name: "OpenVEX 0.2.0",
			document: `{
				"@context": "https://openvex.dev/ns/v0.2.0",
				"@id": "https://example.com/vex/EXAMPLE-2025-0001",
				"author": "Example Inc.",
				"role": "Document Creator",
				"timestamp": "2025-01-02T00:00:00Z",
				"last_updated": "2025-01-03T00:00:00Z",
				"version": 2,
				"tooling": "example-vex-generator/1.0",
				"statements": [
					{
						"@id": "https://example.com/vex/EXAMPLE-2025-0001#1",
						"version": 1,
						"vulnerability": {
							"@id": "https://example.com/vulnerabilities/CVE-2025-0001",
							"name": "CVE-2025-0001",
							"description": "An out-of-bounds write.",
							"aliases": ["GHSA-xxxx-xxxx-xxxx"]
						},
						"timestamp": "2025-01-02T00:00:00Z",
						"last_updated": "2025-01-03T00:00:00Z",
						"products": [
							{
								"@id": "pkg:deb/example/example@1.0",
								"identifiers": {
									"purl": "pkg:deb/example/example@1.0",
									"cpe22": "cpe:/a:example:example:1.0",
									"cpe23": "cpe:2.3:a:example:example:1.0:*:*:*:*:*:*:*"
								},
								"hashes": {
									"md5": "0", "sha1": "1", "sha-256": "2", "sha-384": "3", "sha-512": "4", "sha3-224": "5",
									"sha3-256": "6", "sha3-384": "7", "sha3-512": "8", "blake2s-256": "9", "blake2b-256": "a", "blake2b-512": "b"
								},
								"subcomponents": [
									{
										"@id": "pkg:deb/example/libexample@1.0",
										"identifiers": {"purl": "pkg:deb/example/libexample@1.0"},
										"hashes": {"sha-256": "c"}
									}
								]
							}
						],
						"status": "not_affected",
						"supplier": "Example Inc.",
						"status_notes": "Only the library is affected.",
						"justification": "vulnerable_code_not_in_execute_path",
						"impact_statement": "The vulnerable function is never called."
					},
					{
						"vulnerability": {"name": "CVE-2025-0002"},
						"products": [{"@id": "pkg:deb/example/example@1.0"}],
						"status": "affected",
						"action_statement": "Update to 1.1.",
						"action_statement_timestamp": "2025-01-04T00:00:00Z"
					}
				]
			}`,
		},
		{
			name: "Ubuntu, older shape",
			document: `{
				"metadata": {
					"@context": "https://openvex.dev/ns/v0.2.0",
					"@id": "https://github.com/canonical/ubuntu-security-notices/blob/main/vex/usn/USN-7372-1",
					"author": "Canonical Ltd.",
					"timestamp": "2025-03-26T17:08:28.810633",
					"version": 1
				},
				"statements": [
					{
						"vulnerability": {"@id": "https://ubuntu.com/security/notices/USN-7372-1", "name": "USN-7372-1"},
						"timestamp": "2025-03-26 02:44:10.025070",
						"products": [{"@id": "pkg:deb/ubuntu/varnish@6.2.1-2ubuntu0.2?arch=source&distro=focal"}],
						"status": "fixed"
					}
				]
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var document openvex.VEX
			if err := json.Unmarshal([]byte(tt.document), &document, json.RejectUnknownMembers(true)); err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := json.Marshal(document)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}

			var wantAny, gotAny any
			if err := json.Unmarshal([]byte(tt.document), &wantAny); err != nil {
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
