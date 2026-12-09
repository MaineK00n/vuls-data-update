package cve_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/ubuntu/cve"
)

// TestCVE_roundTrip covers what the fixtures cannot, the live API serving none
// of it on 2026-12-09: null notes and references, headline_cvss, and the CVSS
// sources and scores. Members are in the order the types declare them, so a
// record that comes back as it went in reads the same.
func TestCVE_roundTrip(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{
			name: "nulls",
			in:   `{"id":"CVE-2099-0001","published":null,"updated_at":null,"description":null,"ubuntu_description":null,"notes":null,"codename":null,"priority":null,"cvss3":null,"headline_cvss":null,"impact":null,"status":null,"mitigation":null,"references":null,"bugs":null,"patches":null,"tags":null,"packages":[],"notices_ids":[],"notices":[]}`,
		},
		{
			name: "empty",
			in:   `{"id":"CVE-2099-0002","published":"","updated_at":"","description":"","ubuntu_description":"","notes":[],"codename":"","priority":"","cvss3":0,"headline_cvss":{},"impact":{},"status":"","mitigation":"","references":[],"bugs":[],"patches":{},"tags":{},"packages":[],"notices_ids":[],"notices":[]}`,
		},
		{
			name: "cvss sources and scores",
			in:   `{"id":"CVE-2099-0003","published":null,"updated_at":null,"description":null,"ubuntu_description":null,"notes":[],"codename":null,"priority":null,"cvss3":7.5,"headline_cvss":{"version":"3.1","source":"nvd","baseScore":7.5,"baseSeverity":"HIGH"},"impact":{"baseMetricV3":{"cvssV3":{"baseScore":7.5},"sources":[{"source":"nvd","cvssV3":{"version":"3.1","baseScore":7.5}},{"source":"ubuntu"}],"exploitabilityScore":3.9,"impactScore":3.6},"baseMetricV4":{"cvssV4":{"version":"4.0","baseThreatScore":null},"sources":[{"source":"cna","cvssV4":{"supplementalMetrics":{"safety":null},"environmentalMetrics":{"modifiedBaseMetrics":{}},"threatMetrics":{"exploitMaturity":"X"}}}]}},"status":"active","mitigation":null,"references":[],"bugs":[],"patches":{"pkg":[]},"tags":{"pkg":["pie"]},"packages":[],"notices_ids":[],"notices":[]}`,
		},
		{
			name: "notice members",
			in:   `{"id":"CVE-2099-0004","published":null,"updated_at":null,"description":null,"ubuntu_description":null,"notes":[],"codename":null,"priority":null,"cvss3":null,"headline_cvss":null,"impact":null,"status":null,"mitigation":null,"references":[],"bugs":null,"patches":null,"tags":null,"packages":[{"name":"p","source":"","ubuntu":"","debian":"","statuses":[{"release_codename":"noble","status":"released","description":null,"component":null,"pocket":null}]}],"notices_ids":["USN-1-1"],"notices":[{"id":"USN-1-1","title":null,"instructions":"","references":[],"is_hidden":false,"release_packages":{"noble":[{"name":"p","version":"1","is_source":true,"source_link":null}]},"cves_ids":null}]}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c cve.CVE
			if err := json.Unmarshal([]byte(tt.in), &c); err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := json.Marshal(c, json.Deterministic(true))
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			if string(got) != tt.in {
				t.Errorf("round trip:\n got: %s\nwant: %s", got, tt.in)
			}
		})
	}
}
