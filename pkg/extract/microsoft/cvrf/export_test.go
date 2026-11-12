package cvrf

import (
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
)

var (
	AppendConditions         = appendConditions
	BuildFixedBuildCriterion = buildFixedBuildCriterion
	BuildKBCriterion         = buildKBCriterion
	CVRFOverrides            = cvrfOverrides
	DotNetProductNames       = dotnetProductNames
	IsHotpatchSubType        = isHotpatchSubType
	IsKBCriteria             = isKBCriteria
	KBCumulativeTwins        = kbCumulativeTwins
	VendorFixProductName     = vendorFixProductName
)

func (o cvrfOverride) Validate() error {
	return o.validate()
}

// FixedBuildOverride returns the fixed build that an overrideFixedBuild (or ""
// for an overrideNoFixedBuild) gives the FixedBuild from of product, the name
// the criteria take (see vendorFixProductName), in cve.
func FixedBuildOverride(cve, product, from string) (string, bool) {
	for _, o := range cvrfOverrides {
		if o.cve == cve && vendorFixProductName(o.product, o.from) == product && o.from == from && (o.kind == overrideFixedBuild || o.kind == overrideNoFixedBuild) {
			return o.fixedBuild, true
		}
	}
	return "", false
}

// BuildOverriddenFixedBuildCriterion is buildFixedBuildCriterion of the
// FixedBuild that applyOverrides gives the Vendor Fix.
func BuildOverriddenFixedBuildCriterion(cve, product, rawFixedBuild string) (*criterionTypes.Criterion, error) {
	if fb, ok := FixedBuildOverride(cve, product, cleanFixedBuild(rawFixedBuild)); ok {
		return buildFixedBuildCriterion(cve, product, fb)
	}
	return buildFixedBuildCriterion(cve, product, rawFixedBuild)
}

// BuildUnconvertedCriterion is buildUnconvertedCriterion of the Vendor Fix as
// applyOverrides leaves it: none for an overrideNoFixedBuild, the FixedBuild an
// overrideFixedBuild gives otherwise, and the FixedBuild CVRF lists as
// published.
func BuildUnconvertedCriterion(cve, product, rawFixedBuild, description, url string) (*criterionTypes.Criterion, error) {
	fixedBuild := rawFixedBuild
	if fb, ok := FixedBuildOverride(cve, product, cleanFixedBuild(rawFixedBuild)); ok {
		if fb == "" {
			return nil, nil
		}
		fixedBuild = fb
	}
	return buildUnconvertedCriterion(cve, product, fixedBuild, rawFixedBuild, description, url)
}
