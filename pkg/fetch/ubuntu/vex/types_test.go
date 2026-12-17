package vex_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/vex"
)

// TestVEX reads a document with what Ubuntu writes against OpenVEX, and writes
// it back with nothing lost.
func TestVEX(t *testing.T) {
	tests := []struct {
		name     string
		document string
	}{
		{
			name: "older shape",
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
			var document vex.VEX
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
