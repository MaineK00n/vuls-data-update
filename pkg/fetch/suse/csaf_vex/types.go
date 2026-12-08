package csaf_vex

import csafTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/csaf"

// CSAF and the types it is made of are those of the CSAF specification,
// which the CSAF fetchers share.
type (
	CSAF            = csafTypes.CSAF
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
	Vulnerability   = csafTypes.Vulnerability
)
