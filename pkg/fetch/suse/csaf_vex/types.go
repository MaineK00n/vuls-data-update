package csaf_vex

import csafTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/csaf"

// CSAF is a CSAF document as SUSE writes it. It and the types below embed the
// CSAF specification's types, which the CSAF fetchers share, and replace the
// members that lead to what SUSE writes against the specification.
type CSAF struct {
	csafTypes.CSAF
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
}

type Vulnerability struct {
	csafTypes.Vulnerability
	ProductStatus ProductStatus `json:"product_status,omitzero"`
}

type ProductStatus struct {
	csafTypes.ProductStatus
	// SUSE: known_affected with a space for the underscore, in VEX documents
	// generated on 2023-02-15.
	KnownAffectedWithSpace []ProductID `json:"known affected,omitempty"`
}

// The rest are the CSAF specification's types.
type (
	Acknowledgment  = csafTypes.Acknowledgment
	Branch          = csafTypes.Branch
	Document        = csafTypes.Document
	FullProductName = csafTypes.FullProductName
	Lang            = csafTypes.Lang
	Note            = csafTypes.Note
	ProductGroupID  = csafTypes.ProductGroupID
	ProductID       = csafTypes.ProductID
	ProductTree     = csafTypes.ProductTree
	Reference       = csafTypes.Reference
	Relationship    = csafTypes.Relationship
	Version         = csafTypes.Version
)
