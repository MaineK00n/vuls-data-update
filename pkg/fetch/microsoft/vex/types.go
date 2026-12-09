package vex

import csafTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/csaf"

// VEX is a CSAF VEX document as Microsoft writes it. It and the types below
// embed the CSAF specification's types, which the CSAF fetchers share, and
// replace the members that lead to what Microsoft writes against the
// specification.
type VEX struct {
	csafTypes.CSAF
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
}

type Vulnerability struct {
	csafTypes.Vulnerability
	Scores []Score `json:"scores,omitempty"`
}

type Score struct {
	csafTypes.Score
	CvssV3 *CVSSV3 `json:"cvss_v3,omitempty"`
}

type CVSSV3 struct {
	csafTypes.CVSSV3
	// Microsoft: environmentalScore, misspelled.
	EnvironmentalsScore *float64 `json:"environmentalsScore,omitempty"`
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
