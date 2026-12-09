package json

// ConvertProductName exposes convertProductName to external (black-box) tests.
func ConvertProductName(name string) (base, concrete string, err error) {
	return convertProductName(name)
}

// VendorCPE exports vendorCPE for the test that checks it binds.
const VendorCPE = vendorCPE

// UnconvertedCriterion exposes unconvertedCriterion to external tests.
var UnconvertedCriterion = unconvertedCriterion
