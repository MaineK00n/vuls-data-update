package csaf

import csafTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/csaf"

// CSAF is a CSAF document as Palo Alto Networks writes it. It and the types
// below embed the CSAF specification's types, which the CSAF fetchers share,
// and replace the members that lead to what Palo Alto Networks writes against
// the specification.
type CSAF struct {
	csafTypes.CSAF
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
}

type Vulnerability struct {
	csafTypes.Vulnerability
	Scores  []Score  `json:"scores,omitempty"`
	Threats []Threat `json:"threats,omitempty"`
}

type Score struct {
	csafTypes.Score
	CvssV3 *CVSSV3 `json:"cvss_v3,omitempty"`
	// Palo Alto Networks: a CVSS v4.0 score in scores, which CSAF 2.0 does not
	// define and CSAF 2.1 gives in metrics.
	CvssV4 *csafTypes.CVSSV4 `json:"cvss_v4,omitempty"`
}

type CVSSV3 struct {
	csafTypes.CVSSV3
	// Palo Alto Networks: CVSS v2.0 metrics in a CVSS v3 score.
	AccessComplexity string `json:"accessComplexity,omitempty"`
	// Palo Alto Networks: see AccessComplexity.
	AccessVector string `json:"accessVector,omitempty"`
	// Palo Alto Networks: see AccessComplexity.
	Authentication string `json:"authentication,omitempty"`
}

type Threat struct {
	csafTypes.Threat
	// Palo Alto Networks: a description of the threat, beside the details
	// CSAF defines.
	Description string `json:"description,omitempty"`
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
