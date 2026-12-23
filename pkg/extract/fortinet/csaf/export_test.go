package csaf

import "github.com/pkg/errors"

// Exports for the csaf_test package.

// ProductRef aliases the unexported productRef so external tests can build a
// refMap for ToCriterions.
type ProductRef = productRef

// NewProductRef constructs a ProductRef from a product name and a version
// expression. The name is resolved to a CPE, and checked against the
// whitelist, in ToCriterions.
func NewProductRef(productName, versionExp string) ProductRef {
	return productRef{productName: productName, versionExp: versionExp}
}

// BuildProductRefs exposes buildProductRefs for the tests of the product trees
// it reads and rejects.
var BuildProductRefs = buildProductRefs

// ToCriterions exposes toCriterions for the tests of what it resolves and
// rejects.
var ToCriterions = toCriterions

// IsUnconvertible reports whether err marks a product name or version the
// extractor cannot compare, which a known_affected row keeps in an unconverted
// criterion, rather than an error that fails the extract.
func IsUnconvertible(err error) bool {
	var conversionErr *unconvertibleProductError
	return errors.As(err, &conversionErr)
}
