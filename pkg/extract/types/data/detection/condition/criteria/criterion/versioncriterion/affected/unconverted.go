package affected

import (
	"github.com/MaineK00n/vuls-data-update/pkg/extract/types/internal/enum"
)

// UnconvertedReason says why an extractor left a package unconverted: what
// keeps what the vendor publishes for it from becoming a criterion that
// compares correctly. It is set on every unconverted record, an Affected of
// Type RangeTypeUnconverted and cpecriterion's Range of the same Type, and on
// no other. It is the extractor's statement, as Published is the vendor's: a
// record without one was left unconverted by no decision of the extractor's.
//
// The reasons fall in three groups:
//
//   - The vendor publishes nothing that converts: UnconvertedReasonNoVersion,
//     UnconvertedReasonNoActionRequired, UnconvertedReasonNoBinaryPackage,
//     UnconvertedReasonNoModuleStream and UnconvertedReasonNoRepository. The
//     record stays unconverted until the vendor publishes more.
//   - The extractor does not convert the product yet:
//     UnconvertedReasonNoComparator and UnconvertedReasonNoCPE. Teaching the
//     extractor the product converts it.
//   - The extractor met what it does not know: UnconvertedReasonUnknownProduct,
//     UnconvertedReasonUnparseableVersion and UnconvertedReasonMissingVersion.
//     It is the extractor that has to be fixed, by listing the product, parsing
//     the version or overriding the vendor's value.
//
// `vuls-data-update check unconverted` fails on a record of the third group
// and on a record without a reason, so that what an extractor should convert
// does not stay unconverted unnoticed. Which products or values a case covers
// is in the extractor's code comment.
//
// It is a string so that unmarshaling never validates against the known set:
// data produced by a newer vuls-data-update, carrying reasons this build does
// not know, still round-trips losslessly.
type UnconvertedReason string

const (
	// UnconvertedReasonNoVersion: the vendor names no version that a range could
	// be built from. In microsoft-cvrf, the fix is a link
	// ("https://aka.ms/OfficeSecurityReleases"), a release tag ("11.0 RC1"), a
	// placeholder ("15.0.5415.xxxxxx"), another value that is no version as it
	// stands, which the extractor's code comment lists, or nothing; or it is a
	// version an override keeps from comparison, since the product's versions
	// carry parts it lacks ("10.8451" of a product compared by Windows build).
	// In openssh-security, the vendor says the product is affected without
	// naming a version, so a range would cover every release.
	UnconvertedReasonNoVersion UnconvertedReason = "no-version"

	// UnconvertedReasonNoActionRequired: the vendor states that no customer action
	// is required, so a host has no fix to lack (microsoft-cvrf).
	UnconvertedReasonNoActionRequired UnconvertedReason = "no-action-required"

	// UnconvertedReasonNoBinaryPackage: the vendor names the fixed package only as
	// no host has it installed. A source RPM listed without a binary RPM of the
	// same name and version (redhat-csaf, redhat-vex), a source RPM whose binary
	// RPMs may carry another epoch, or a module build whose RPMs the vendor does
	// not list (redhat-cve).
	UnconvertedReasonNoBinaryPackage UnconvertedReason = "no-binary-package"

	// UnconvertedReasonNoModuleStream: the vendor lists a module package without
	// its module:stream, which would tell it apart from the non-modular package
	// of the same name (rocky-errata).
	UnconvertedReasonNoModuleStream UnconvertedReason = "no-module-stream"

	// UnconvertedReasonNoRepository: the fix is for an update stream whose
	// repository the data does not name, so it cannot be limited to the hosts it
	// applies to (redhat-cve's EUS, AUS, E4S, TUS and the like).
	UnconvertedReasonNoRepository UnconvertedReason = "no-repository"

	// UnconvertedReasonNoComparator: the vendor names a version, but the extractor
	// has no comparator for the versions of the product: a tool, an extension, a
	// mobile app or another product outside the families the extractor compares
	// (microsoft-cvrf).
	UnconvertedReasonNoComparator UnconvertedReason = "no-comparator"

	// UnconvertedReasonNoCPE: the extractor knows no CPE for the product, so the
	// criterion's CPE names the vendor only. paloalto-json takes the CPEs the
	// vendor publishes and no others, so its product stays here until the vendor
	// publishes one or the extractor maps the product to one.
	UnconvertedReasonNoCPE UnconvertedReason = "no-cpe"

	// UnconvertedReasonUnknownProduct: the product looks like one the extractor
	// converts, but it is not in the extractor's list of them. Listing it
	// converts it.
	UnconvertedReasonUnknownProduct UnconvertedReason = "unknown-product"

	// UnconvertedReasonUnparseableVersion: the vendor names a version that the
	// comparator of the product cannot parse. Teaching the comparator the format,
	// or overriding the value, converts it.
	UnconvertedReasonUnparseableVersion UnconvertedReason = "unparseable-version"

	// UnconvertedReasonMissingVersion: the vendor names no version for a product
	// whose fixes the extractor expects to carry one, e.g. a build of the
	// Microsoft Edge browser. Overriding the vendor's data with the version
	// converts it.
	UnconvertedReasonMissingVersion UnconvertedReason = "missing-version"
)

// UnconvertedReasons returns every UnconvertedReason this build knows, in
// declaration order. The known set must be append-only: data already extracted
// carries the values.
func UnconvertedReasons() []UnconvertedReason {
	return []UnconvertedReason{
		UnconvertedReasonNoVersion,
		UnconvertedReasonNoActionRequired,
		UnconvertedReasonNoBinaryPackage,
		UnconvertedReasonNoModuleStream,
		UnconvertedReasonNoRepository,
		UnconvertedReasonNoComparator,
		UnconvertedReasonNoCPE,
		UnconvertedReasonUnknownProduct,
		UnconvertedReasonUnparseableVersion,
		UnconvertedReasonMissingVersion,
	}
}

// Compare orders r against s by vocabulary rank, the declaration order of
// UnconvertedReasons(). Values outside the vocabulary sort after every known
// value, lexicographically among themselves.
func (r UnconvertedReason) Compare(s UnconvertedReason) int {
	return unconvertedReasonVocabulary.Compare(r, s)
}

var unconvertedReasonVocabulary = enum.NewVocabulary(UnconvertedReasons())
