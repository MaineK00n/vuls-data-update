package product

import (
	"strings"

	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	ccTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion"
	ccRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
)

// VendorCPE is the CPE of every unconverted criterion: Fortinet, with every
// other attribute but the part ANY. A CPE 2.3 part must be a, o or h to bind
// (go-cpe, cpecriterion), so it is "a"; the criterion never matches, so the
// part decides nothing.
const VendorCPE = "cpe:2.3:a:fortinet:*:*:*:*:*:*:*:*:*"

// UnconvertedCriterion preserves an affected Fortinet product and its
// published version expression for inspection. An unconverted range takes no
// part in detection.
//
// Its CPE names the vendor only (VendorCPE), even for a product Resolve knows:
// vuls v0.43.0 and earlier collect the part:vendor:product of every CPE
// criterion of a verified source as products the source has judged, and drop
// other sources' matches on them for the same CVE, so the product's CPE here
// would suppress those matches while this criterion matches nothing (vuls
// leaves unconverted criteria out since future-architect/vuls#2730).
// Description holds the product name and its version expression, each
// trimmed, joined by a space: CSAF publishes them as "<product>/<expression>",
// and a CVRF version branch may repeat the product name, which the caller
// strips.
func UnconvertedCriterion(name, version string) criterionTypes.Criterion {
	return criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeCPE,
		CPE: &ccTypes.Criterion{
			Vulnerable: true,
			FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
			CPE:        VendorCPE,
			Range: &ccRangeTypes.Range{
				Type:      ccRangeTypes.RangeTypeUnconverted,
				Published: &affectedTypes.Published{Description: strings.TrimSpace(strings.TrimSpace(name) + " " + strings.TrimSpace(version))},
			},
		},
	}
}
