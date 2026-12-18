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
// (go-cpe, cpecriterion), so it is "a". vuls2 looks a CPE criterion up by its
// part, vendor and product, so only a query for every Fortinet application
// (cpe:2.3:a:fortinet:*:...) reaches it (see UnconvertedCriterion).
const VendorCPE = "cpe:2.3:a:fortinet:*:*:*:*:*:*:*:*:*"

// UnconvertedCriterion preserves an affected Fortinet product and its
// published version expression for inspection. An unconverted range takes no
// part in detection.
//
// Its CPE names the vendor only (VendorCPE), even for a product Resolve knows:
// vuls v0.43.0 and earlier collect the part:vendor:product of every CPE
// criterion of a verified source as products the source has judged, and drop
// other sources' matches on them for the same CVE, so the product's CPE here
// would suppress those matches. A reader that knows the unconverted range
// detects nothing with this criterion: vuls leaves it out since
// future-architect/vuls#2730, and cpecriterion's Accept takes no query on it.
// vuls v0.43.0 and earlier do not know that range, and accept on it the only
// query that reaches VendorCPE, one for every Fortinet application, at Exact
// quality for version *.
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
