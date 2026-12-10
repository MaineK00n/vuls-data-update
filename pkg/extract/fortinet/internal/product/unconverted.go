package product

import (
	"strings"

	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	ccTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion"
	ccRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
)

// UnconvertedCriterion preserves an affected Fortinet product and its
// published version expression for inspection. An unconverted range takes no
// part in detection even when the product has a known CPE.
func UnconvertedCriterion(name, version string) criterionTypes.Criterion {
	const vendorCPE = "cpe:2.3:a:fortinet:*:*:*:*:*:*:*:*"
	cpe := vendorCPE
	if cpes, _, _ := Resolve(name); len(cpes) > 0 {
		cpe = cpes[0]
	}
	return criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeCPE,
		CPE: &ccTypes.Criterion{
			Vulnerable: true,
			FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
			CPE:        ccTypes.CPE(cpe),
			Range: &ccRangeTypes.Range{
				Type:      ccRangeTypes.RangeTypeUnconverted,
				Published: &affectedTypes.Published{Description: strings.TrimSpace(name + " " + version)},
			},
		},
	}
}
