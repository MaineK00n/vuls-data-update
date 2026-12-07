package cve_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cve"
)

// TestCVE reads a record with every member it names known to the CVE Record
// Format, and writes it back with nothing lost.
func TestCVE(t *testing.T) {
	tests := []struct {
		name   string
		record string
	}{
		{
			name: "published, with what CNAs write against the format",
			record: `{
				"dataType": "CVE_RECORD",
				"dataVersion": "5.2",
				"cveMetadata": {
					"cveId": "CVE-2025-0001",
					"assignerOrgId": "00000000-0000-4000-8000-000000000001",
					"assignerShortName": "example",
					"requesterUserId": "00000000-0000-4000-8000-000000000002",
					"serial": 1,
					"state": "PUBLISHED",
					"datePublished": "2025-01-02T00:00:00.000Z",
					"dateUpdated": "2025-01-03T00:00:00.000Z",
					"dateReserved": "2025-01-01T00:00:00.000Z"
				},
				"containers": {
					"cna": {
						"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000001", "shortName": "example", "dateUpdated": "2025-01-03T00:00:00.000Z"},
						"title": "Out-of-bounds write in the parser of Example",
						"descriptions": [{"lang": "en", "value": "An out-of-bounds write.", "supportingMedia": [{"type": "text/html", "base64": false, "value": "<p>An out-of-bounds write.</p>"}]}],
						"affected": [
							{
								"vendor": "Example",
								"product": "Example",
								"collectionURL": "https://example.com/packages",
								"packageName": "example",
								"cpes": ["cpe:2.3:a:example:example:*:*:*:*:*:*:*:*"],
								"modules": ["parser"],
								"programFiles": ["src/parser.c"],
								"programRoutines": [{"name": "parse"}],
								"platforms": ["Linux"],
								"repo": "https://example.com/example.git",
								"defaultStatus": "unaffected",
								"versions": [{"status": "affected", "versionType": "semver", "version": "1.0", "lessThan": "1.2", "changes": [{"at": "1.1", "status": "unaffected"}]}],
								"packageURL": "pkg:generic/example"
							},
							{
								"vendor": "Example",
								"product": "Example Desktop",
								"defaultStatus": "affected",
								"cpe": ["cpe:2.3:a:example:example_desktop:2025:*:*:*:*:*:*:*"],
								"x_edition": "LTS",
								"x_SWEdition": "LTS"
							}
						],
						"cpeApplicability": [{
							"operator": "AND",
							"negate": false,
							"nodes": [
								{"operator": "OR", "negate": false, "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:example:example:*:*:*:*:*:*:*:*", "matchCriteriaId": "00000000-0000-4000-8000-000000000003", "versionStartIncluding": "1.0", "versionEndExcluding": "1.1"}]},
								{"operator": "OR", "negated": false, "cpeMatch": [{"vulnerable": false, "criteria": "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "versionStartExcluding": "4.0", "versionEndIncluding": "6.0"}]}
							]
						}],
						"problemTypes": [{"descriptions": [{"type": "CWE", "lang": "en", "description": "CWE-787 Out-of-bounds Write", "cweId": "CWE-787", "references": [{"url": "https://cwe.mitre.org/data/definitions/787.html"}]}]}],
						"impacts": [{"descriptions": [{"lang": "en", "value": "CAPEC-100 Overflow Buffers"}], "capecId": "CAPEC-100"}],
						"metrics": [
							{"format": "CVSS", "scenarios": [{"lang": "en", "value": "GENERAL"}], "cvssV3_1": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": 9.8, "baseSeverity": "CRITICAL"}},
							{"format": "CVSS", "cvssV4_0": {"version": "4.0", "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "baseScore": 9.3, "baseSeverity": "CRITICAL"}},
							{"other": {"type": "example", "content": {"kept": ["as", 1, true, null]}}}
						],
						"workarounds": [{"lang": "en", "value": "Disable the parser."}],
						"solutions": [{"lang": "en", "value": "Upgrade to 1.1."}],
						"exploits": [{"lang": "en", "value": "No exploitation is known."}],
						"configurations": [{"lang": "en", "value": "The parser is enabled."}],
						"references": [{"name": "EX-2025-0001", "tags": ["vendor-advisory"], "url": "https://example.com/advisories/EX-2025-0001"}],
						"timeline": [{"time": "2025-01-01T00:00:00.000Z", "lang": "en", "value": "Reported"}],
						"credits": [{"type": "finder", "lang": "en", "user": "00000000-0000-4000-8000-000000000004", "value": "A finder"}],
						"source": {"advisory": "EX-2025-0001", "discovery": "EXTERNAL"},
						"tags": ["unsupported-when-assigned"],
						"taxonomyMappings": [{"taxonomyVersion": "v13", "taxonomyName": "ATT&CK", "taxonomyRelations": [{"taxonomyId": "T1190", "relationshipName": "mitigated by", "relationshipValue": "M1050"}]}],
						"dateAssigned": "2025-01-01T00:00:00.000Z",
						"datePublic": "2025-01-02T00:00:00.000Z",
						"x_generator": {"engine": "Vulnogram 0.2.0"},
						"x_legacyV4Record": {"data_type": "CVE"}
					},
					"adp": [{
						"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000005", "shortName": "Example-ADP", "dateUpdated": "2025-01-04T00:00:00.000Z"},
						"title": "Example ADP",
						"affected": [{"vendor": "Example", "product": "Example", "defaultStatus": "unknown", "packageURL": "pkg:generic/example"}],
						"cpeApplicability": [{"nodes": [{"operator": "OR", "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:example:example:1.0:*:*:*:*:*:*:*"}]}]}],
						"metrics": [{"other": {"type": "ssvc", "content": {"id": "CVE-2025-0001", "role": "CISA Coordinator", "version": "2.0.3", "options": [{"Exploitation": "none"}], "timestamp": "2025-01-04T00:00:00.000Z"}}}],
						"references": [{"tags": ["x_transferred"], "url": "https://example.com/advisories/EX-2025-0001"}],
						"tags": ["x_example"],
						"datePublic": "2025-01-04T00:00:00.000Z",
						"x_adpType": "supplier",
						"x_generator": {"engine": "ADPogram 0.0.1"}
					}]
				}
			}`,
		},
		{
			name: "rejected",
			record: `{
				"dataType": "CVE_RECORD",
				"dataVersion": "5.2",
				"cveMetadata": {
					"cveId": "CVE-2025-0002",
					"assignerOrgId": "00000000-0000-4000-8000-000000000001",
					"state": "REJECTED",
					"dateUpdated": "2025-01-05T00:00:00.000Z",
					"dateRejected": "2025-01-05T00:00:00.000Z"
				},
				"containers": {
					"cna": {
						"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000001"},
						"rejectedReasons": [{"lang": "en", "value": "A duplicate of CVE-2025-0001."}],
						"replacedBy": ["CVE-2025-0001"],
						"x_generator": {"engine": "Vulnogram 0.2.0"}
					}
				}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var record cve.CVE
			if err := json.Unmarshal([]byte(tt.record), &record, json.RejectUnknownMembers(true)); err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := json.Marshal(record)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}

			var wantAny, gotAny any
			if err := json.Unmarshal([]byte(tt.record), &wantAny); err != nil {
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

// TestCVE_extensions shows that a container keeps the members whose names
// match ^x_[^.]*$, and skips any other member the format does not name.
func TestCVE_extensions(t *testing.T) {
	tests := []struct {
		name   string
		record string
		want   string
	}{
		{
			name: "extensions are kept",
			record: `{
				"dataType": "CVE_RECORD",
				"dataVersion": "5.2",
				"cveMetadata": {"cveId": "CVE-2025-0003", "assignerOrgId": "00000000-0000-4000-8000-000000000001", "state": "PUBLISHED"},
				"containers": {
					"cna": {"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000001"}, "x_generator": {"engine": "Vulnogram 0.2.0"}, "x_": [1, "two"]},
					"adp": [{"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000005"}, "x_adpType": "supplier"}]
				}
			}`,
			want: `{
				"dataType": "CVE_RECORD",
				"dataVersion": "5.2",
				"cveMetadata": {"cveId": "CVE-2025-0003", "assignerOrgId": "00000000-0000-4000-8000-000000000001", "state": "PUBLISHED"},
				"containers": {
					"cna": {"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000001"}, "x_generator": {"engine": "Vulnogram 0.2.0"}, "x_": [1, "two"]},
					"adp": [{"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000005"}, "x_adpType": "supplier"}]
				}
			}`,
		},
		{
			name: "other members are skipped",
			record: `{
				"dataType": "CVE_RECORD",
				"dataVersion": "5.2",
				"cveMetadata": {"cveId": "CVE-2025-0004", "assignerOrgId": "00000000-0000-4000-8000-000000000001", "state": "PUBLISHED"},
				"containers": {
					"cna": {"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000001"}, "notInFormat": true, "x_with.dot": 1, "X_upper": 2},
					"adp": [{"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000005"}, "notInFormat": true, "x_kept": 3}]
				}
			}`,
			want: `{
				"dataType": "CVE_RECORD",
				"dataVersion": "5.2",
				"cveMetadata": {"cveId": "CVE-2025-0004", "assignerOrgId": "00000000-0000-4000-8000-000000000001", "state": "PUBLISHED"},
				"containers": {
					"cna": {"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000001"}},
					"adp": [{"providerMetadata": {"orgId": "00000000-0000-4000-8000-000000000005"}, "x_kept": 3}]
				}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var record cve.CVE
			if err := json.Unmarshal([]byte(tt.record), &record); err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := json.Marshal(record)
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
