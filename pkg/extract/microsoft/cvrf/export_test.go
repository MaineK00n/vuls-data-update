package cvrf

import (
	"maps"
	"slices"

	"github.com/pkg/errors"

	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/cvrf"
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
	UnconvertedVendorFixURL  = unconvertedVendorFixURL
	VendorFixProductName     = vendorFixProductName
)

// IsFixedBuildConversionError reports whether err marks a FixedBuild CVRF lists
// that does not convert, which buildDetections keeps unconverted, rather than
// an error that fails the extract.
func IsFixedBuildConversionError(err error) bool {
	var conversionErr *fixedBuildConversionError
	return errors.As(err, &conversionErr)
}

// ValidateFixedBuild is validateFixedBuild.
var ValidateFixedBuild = validateFixedBuild

// ErrUnhandledFixedBuildRangeType is errUnhandledFixedBuildRangeType.
var ErrUnhandledFixedBuildRangeType = errUnhandledFixedBuildRangeType

func (o cvrfOverride) Validate() error {
	return o.validate()
}

// FixedBuildKey returns the (cve, product, from) an overrideFixedBuild or
// overrideNoFixedBuild reads, and false for the other kinds.
func (o cvrfOverride) FixedBuildKey() ([3]string, bool) {
	if o.kind != overrideFixedBuild && o.kind != overrideNoFixedBuild {
		return [3]string{}, false
	}
	return [3]string{o.cve, o.product, o.from}, true
}

var (
	OverrideExcludeVulnerability = overrideExcludeVulnerability
	OverrideRenameProduct        = overrideRenameProduct
	OverrideAddProduct           = overrideAddProduct
	OverrideFixedBuild           = overrideFixedBuild
	OverrideNoFixedBuild         = overrideNoFixedBuild
	OverrideExcludeVendorFix     = overrideExcludeVendorFix
	OverrideAddVendorFix         = overrideAddVendorFix
)

// Override is a cvrfOverride that a test builds.
type Override struct {
	CVE        string
	Kind       overrideKind
	Product    string
	RenameTo   string
	From       string
	FixedBuild string
	KBID       string
	Hotpatch   bool
}

func (o Override) cvrfOverride() cvrfOverride {
	return cvrfOverride{cve: o.CVE, kind: o.Kind, product: o.Product, renameTo: o.RenameTo, from: o.From, fixedBuild: o.FixedBuild, kbID: o.KBID, hotpatch: o.Hotpatch}
}

// ValidateOverride is validate of o.
func ValidateOverride(o Override) error {
	return o.cvrfOverride().validate()
}

// AppliedRemediation is a remediation as applyOverrides leaves it.
type AppliedRemediation struct {
	Type             string
	ProductID        []string
	FixedBuild       string
	ListedFixedBuild string
}

// AppliedOverrides is what applyOverrides leaves of an entry.
type AppliedOverrides struct {
	Remediations []AppliedRemediation
	Products     map[string]string
	NoFixedBuild []int
	Unfixed      []string
	// Unused lists the overrides that took effect nowhere.
	Unused []string
}

// EdgeFixedBuildKinds is edgeFixedBuildKinds, with each kind as its String.
func EdgeFixedBuildKinds(conditions []conditionTypes.Condition) map[string]string {
	m := make(map[string]string)
	for product, kind := range edgeFixedBuildKinds(conditions) {
		m[product] = kind.String()
	}
	return m
}

// ExtractWithOverrides runs Extract with overrides in place of cvrfOverrides,
// which it swaps for the call: a test using it must not run in parallel.
func ExtractWithOverrides(overrides []Override, args string, opts ...Option) error {
	saved, savedIndex := cvrfOverrides, cvrfOverrideIndex
	defer func() { cvrfOverrides, cvrfOverrideIndex = saved, savedIndex }()
	cvrfOverrides, cvrfOverrideIndex = nil, make(map[string][]int)
	for i, o := range overrides {
		cvrfOverrides = append(cvrfOverrides, o.cvrfOverride())
		cvrfOverrideIndex[o.CVE] = append(cvrfOverrideIndex[o.CVE], i)
	}
	return Extract(args, opts...)
}

// ApplyOverrides applies os, in place of cvrfOverrides, to the entry v of a
// document whose product tree is products.
func ApplyOverrides(os []Override, v cvrf.Vulnerability, products map[string]string) AppliedOverrides {
	saved, savedIndex := cvrfOverrides, cvrfOverrideIndex
	defer func() { cvrfOverrides, cvrfOverrideIndex = saved, savedIndex }()
	cvrfOverrides, cvrfOverrideIndex = nil, make(map[string][]int)
	for i, o := range os {
		cvrfOverrides = append(cvrfOverrides, o.cvrfOverride())
		cvrfOverrideIndex[o.CVE] = append(cvrfOverrideIndex[o.CVE], i)
	}

	u := newOverrideUsage()
	u.see(v.CVE)
	o := applyOverrides(v, products, u)

	a := AppliedOverrides{
		Products:     o.products,
		NoFixedBuild: slices.Sorted(maps.Keys(o.noFixedBuild)),
		Unfixed:      slices.Sorted(maps.Keys(o.unfixed)),
		Unused:       u.unused(),
	}
	for ri, r := range o.v.Remediations.Remediation {
		a.Remediations = append(a.Remediations, AppliedRemediation{Type: r.Type, ProductID: r.ProductID, FixedBuild: r.FixedBuild, ListedFixedBuild: o.listedFixedBuild(ri)})
	}
	return a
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
