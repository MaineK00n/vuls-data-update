package v5

import cveTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cve"

// CVE and the types it is made of are those of the CVE Record Format, which
// the fetchers of CVE records share.
type (
	CVE              = cveTypes.CVE
	CVEMetadata      = cveTypes.CVEMetadata
	ProviderMetadata = cveTypes.ProviderMetadata
	Description      = cveTypes.Description
	Product          = cveTypes.Product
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
