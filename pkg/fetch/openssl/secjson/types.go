package secjson

import cveTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cve"

// Statements is the content of statements.json, which collects OpenSSL's
// remarks that are not tied to a single CVE record.
type Statements struct {
	Statements []Statement `json:"statements,omitempty"`
	Disputed   []Statement `json:"disputed,omitempty"`
}

type Statement struct {
	Base string  `json:"base"`
	CVE  *string `json:"cve,omitempty"`
	Text string  `json:"text"`
}

// CVE and the types it is made of are those of the CVE Record Format, which
// the fetchers of CVE records share.
type (
	CVE              = cveTypes.CVE
	Containers       = cveTypes.Containers
	CNA              = cveTypes.CNA
	ADP              = cveTypes.ADP
	CVEMetadata      = cveTypes.CVEMetadata
	ProviderMetadata = cveTypes.ProviderMetadata
	Description      = cveTypes.Description
	SupportingMedia  = cveTypes.SupportingMedia
	Product          = cveTypes.Product
	CPEApplicability = cveTypes.CPEApplicability
	CPENode          = cveTypes.CPENode
	CPEMatch         = cveTypes.CPEMatch
	ProblemType      = cveTypes.ProblemType
	Impact           = cveTypes.Impact
	Metric           = cveTypes.Metric
	CVSSv2           = cveTypes.CVSSv2
	CVSSv30          = cveTypes.CVSSv30
	CVSSv31          = cveTypes.CVSSv31
	CVSSv40          = cveTypes.CVSSv40
	SSVC             = cveTypes.SSVC
	KEV              = cveTypes.KEV
	Reference        = cveTypes.Reference
	Timeline         = cveTypes.Timeline
	Credits          = cveTypes.Credits
	TaxonomyMappings = cveTypes.TaxonomyMappings
)
