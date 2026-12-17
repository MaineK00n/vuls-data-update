package json_test

import (
	"path/filepath"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/cisco/json"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	ccTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion"
	ccRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
)

func TestExtract(t *testing.T) {
	tests := []struct {
		name     string
		args     string
		hasError bool
	}{
		{
			name: "happy",
			args: "./testdata/fixtures",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			err := json.Extract(tt.args, json.WithDir(dir))
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred, test passed
				return
			default:
				if err := utiltest.Diff(filepath.Join("testdata", "golden"), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

func TestConvertProductName(t *testing.T) {
	tests := []struct {
		name         string
		product      string
		wantBase     string
		wantConcrete string
		hasError     bool
	}{
		{
			name:         "asa exact version",
			product:      "Cisco Adaptive Security Appliance (ASA) Software 9.20.1",
			wantBase:     "cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*",
			wantConcrete: "cpe:2.3:o:cisco:adaptive_security_appliance_software:9.20.1.0:*:*:*:*:*:*:*",
		},
		{
			name:         "secure firewall asa rename maps to same product",
			product:      "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software 9.20.1",
			wantBase:     "cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*",
			wantConcrete: "cpe:2.3:o:cisco:adaptive_security_appliance_software:9.20.1.0:*:*:*:*:*:*:*",
		},
		{
			name:         "nx-os version with parens is escaped",
			product:      "Cisco NX-OS Software 10.1(1)",
			wantBase:     "cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*",
			wantConcrete: `cpe:2.3:o:cisco:nx-os:10.1\(1\):*:*:*:*:*:*:*`,
		},
		{
			name:    "skip value Base yields empty",
			product: "Cisco Adaptive Security Appliance (ASA) Software Base",
		},
		{
			name:    "family without a version or the trailing space yields empty",
			product: "Cisco NX-OS Software",
		},
		{
			name:    "family under the Cisco IOS catch-all without the trailing space yields empty",
			product: "Cisco IOS XR Software",
		},
		{
			name:    "unknown family yields empty",
			product: "Cisco Identity Services Engine 3.1.0",
		},
		{
			name:    "known unparseable product name is skipped",
			product: "Cisco IOS XE Software .0",
		},
		{
			name:    "known unparseable WLC build is skipped",
			product: "Cisco Wireless LAN Controller (WLC) 3.6.0E",
		},
		{
			name:    "known truncated IOS XE version is skipped",
			product: "Cisco IOS XE Software (3)S2.1",
		},
		{
			name:    "known IOS XG typo family is skipped",
			product: "Cisco IOS XG Software ",
		},
		{
			name:    "known IOS XG typo family without the trailing space is skipped",
			product: "Cisco IOS XG Software",
		},
		{
			name:    "IOS XR family-level Base entry is skipped",
			product: "Cisco IOS XR Software Base",
		},
		{
			name:    "known unparseable IOS XR build is skipped",
			product: "Cisco IOS XR Software 5.1.1.K9SEC",
		},
		{
			name:    "known four-part IOS XR name is skipped",
			product: "Cisco IOS XR Software 6.0.2.01",
		},
		{
			name:    "known name with surrounding spaces is skipped",
			product: " Cisco IOS XR Software 6.0.2.01 ",
		},
		{
			name:    "known FTD hotfix placeholder is skipped",
			product: "Cisco Secure Firewall Threat Defense (FTD) Software 6.2.1 Hotfix",
		},
		{
			name:         "asa ED designator is stripped",
			product:      "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software 9.0.1.ED",
			wantBase:     "cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*",
			wantConcrete: "cpe:2.3:o:cisco:adaptive_security_appliance_software:9.0.1.0:*:*:*:*:*:*:*",
		},
		{
			name:         "asa SMP.ED designators are stripped",
			product:      "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software 9.1.6.SMP.ED",
			wantBase:     "cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*",
			wantConcrete: "cpe:2.3:o:cisco:adaptive_security_appliance_software:9.1.6.0:*:*:*:*:*:*:*",
		},
		{
			name:         "asa SMP designator on a four-part release is stripped",
			product:      "Cisco Adaptive Security Appliance (ASA) Software 9.2.2.4.SMP",
			wantBase:     "cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*",
			wantConcrete: "cpe:2.3:o:cisco:adaptive_security_appliance_software:9.2.2.4:*:*:*:*:*:*:*",
		},
		{
			name:     "asa unknown letter suffix still errors",
			product:  "Cisco Adaptive Security Appliance (ASA) Software 9.1.6.FOO",
			hasError: true,
		},
		{
			name:     "unknown unparseable version errors",
			product:  "Cisco Wireless LAN Controller (WLC) 9.9.9Z",
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			base, concrete, err := json.ConvertProductName(tt.product)
			switch {
			case err != nil && !tt.hasError:
				t.Errorf("ConvertProductName(%q) unexpected error: %v", tt.product, err)
			case err == nil && tt.hasError:
				t.Errorf("ConvertProductName(%q) expected error, got base %q concrete %q", tt.product, base, concrete)
			case err == nil && (base != tt.wantBase || concrete != tt.wantConcrete):
				t.Errorf("ConvertProductName(%q) = (%q, %q), want (%q, %q)", tt.product, base, concrete, tt.wantBase, tt.wantConcrete)
			}
		})
	}
}

// The CPE of an unconverted criterion is never matched, but cpecriterion
// unbinds it before it reads the unconverted Range, so it has to bind like any
// other: Accept then takes no query, and fails none.
func TestVendorCPEBinds(t *testing.T) {
	c, ok := json.UnconvertedCriterion("Cisco Catalyst SD-WAN Manager 20.9.1", "NA")
	if !ok {
		t.Fatal("no unconverted criterion")
	}
	for _, query := range []string{"cpe:2.3:a:cisco:catalyst_sd-wan_manager:20.9.1:*:*:*:*:*:*:*", string(json.VendorCPE)} {
		if got, _, err := c.CPE.Accept(ccTypes.Query{CPE: query}); err != nil || got != ccTypes.MatchQualityNone {
			t.Errorf("Accept(%q) = %v, %v, want %v, nil", query, got, err, ccTypes.MatchQualityNone)
		}
	}
}

func TestUnconvertedCriterion(t *testing.T) {
	const url = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-x"
	tests := []struct {
		name    string
		product string
		url     string
		wantOK  bool
		wantCPE string
		wantDsc string
		wantURL string
	}{
		{name: "placeholder of a mapped family", product: "Cisco Adaptive Security Appliance (ASA) Software Base", url: url},
		{name: "placeholder of another mapped family", product: "Cisco Wireless LAN Controller (WLC) Base", url: url},
		{name: "blank name", product: "  ", url: url},
		{name: "unmapped family", product: "Cisco Catalyst SD-WAN Manager 20.9.1", url: url, wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco Catalyst SD-WAN Manager 20.9.1", wantURL: url},
		{name: "unmapped family, trailing space trimmed", product: "Cisco Cyber Vision ", url: url, wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco Cyber Vision", wantURL: url},
		{name: "mapped family, version does not parse", product: "Cisco IOS XR Software 6.0.2.01", url: url, wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco IOS XR Software 6.0.2.01", wantURL: url},
		{name: "mapped family without a version", product: "Cisco IOS XR Software ", url: url, wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco IOS XR Software", wantURL: url},
		{name: "mapped family without a version or the trailing space", product: "Cisco NX-OS Software", url: url, wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco NX-OS Software", wantURL: url},
		{name: "mapped family under the Cisco IOS catch-all without a version or the trailing space", product: "Cisco IOS XR Software", url: url, wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco IOS XR Software", wantURL: url},
		{name: "placeholder of a mapped family with surrounding spaces", product: " Cisco IOS XR Software Base ", url: url},
		{name: "mapped family variant without a version", product: "Cisco Firepower Threat Defense Software for Firepower 1000/2100 Series ", url: url, wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco Firepower Threat Defense Software for Firepower 1000/2100 Series", wantURL: url},
		{name: "mapped prefix, rest names no version", product: "Cisco IOS XG Software ", url: url, wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco IOS XG Software", wantURL: url},
		{name: "publication URL NA", product: "Cisco Cyber Vision", url: "NA", wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco Cyber Vision"},
		{name: "publication URL with surrounding spaces", product: "Cisco Cyber Vision", url: " " + url + " ", wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco Cyber Vision", wantURL: url},
		{name: "publication URL NA with surrounding spaces", product: "Cisco Cyber Vision", url: " NA ", wantOK: true, wantCPE: string(json.VendorCPE), wantDsc: "Cisco Cyber Vision"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, ok := json.UnconvertedCriterion(tt.product, tt.url)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if c.Type != criterionTypes.CriterionTypeCPE || c.CPE == nil || !c.CPE.Vulnerable {
				t.Fatalf("criterion = %+v, want a vulnerable CPE criterion", c)
			}
			if got := string(c.CPE.CPE); got != tt.wantCPE {
				t.Errorf("CPE = %q, want %q", got, tt.wantCPE)
			}
			if c.CPE.Range == nil || c.CPE.Range.Type != ccRangeTypes.RangeTypeUnconverted || c.CPE.Range.Published == nil {
				t.Fatalf("Range = %+v, want an unconverted range with Published", c.CPE.Range)
			}
			if got := c.CPE.Range.Published.Description; got != tt.wantDsc {
				t.Errorf("Description = %q, want %q", got, tt.wantDsc)
			}
			if got := c.CPE.Range.Published.URL; got != tt.wantURL {
				t.Errorf("URL = %q, want %q", got, tt.wantURL)
			}
		})
	}
}
