package osv_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/osv"
)

// TestOSV reads a record with every member of the OSV schema, and writes it
// back with nothing lost.
func TestOSV(t *testing.T) {
	tests := []struct {
		name   string
		record string
	}{
		{
			name: "OSV 1.9.3",
			record: `{
				"schema_version": "1.9.3",
				"id": "EXAMPLE-2025-0001",
				"modified": "2025-01-03T00:00:00Z",
				"published": "2025-01-02T00:00:00Z",
				"withdrawn": "2025-01-04T00:00:00Z",
				"aliases": ["CVE-2025-0001"],
				"upstream": ["CVE-2025-0001"],
				"related": ["EXAMPLE-2025-0002"],
				"summary": "Out-of-bounds write in the parser",
				"details": "An out-of-bounds write.",
				"severity": [
					{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "source": "NVD"},
					{"type": "Ubuntu", "score": "medium", "source": "SELF"}
				],
				"affected": [{
					"package": {"ecosystem": "PyPI", "name": "example", "purl": "pkg:pypi/example"},
					"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "source": "CNA"}],
					"ranges": [
						{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.1"}], "database_specific": {"kept": ["as", 1, true, null]}},
						{"type": "GIT", "repo": "https://example.com/example.git", "events": [{"introduced": "0"}, {"last_affected": "abc"}, {"limit": "def"}]}
					],
					"versions": ["1.0"],
					"ecosystem_specific": {"severity": "HIGH"},
					"database_specific": {"source": "https://example.com/EXAMPLE-2025-0001.json"}
				}],
				"references": [{"type": "ADVISORY", "url": "https://example.com/advisories/EXAMPLE-2025-0001"}],
				"credits": [{"name": "A finder", "contact": ["mailto:finder@example.com"], "type": "FINDER"}],
				"database_specific": {"cwe_ids": ["CWE-787"], "severity": "HIGH"}
			}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var record osv.OSV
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
