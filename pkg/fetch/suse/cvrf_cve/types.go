package cvrf_cve

import cvrfTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cvrf"

// CVRF and the types it is made of are those of the CVRF specification, which
// the CVRF fetchers share.
type (
	CVRF            = cvrfTypes.CVRF
	Branch          = cvrfTypes.Branch
	FullProductName = cvrfTypes.FullProductName
	LocalizedString = cvrfTypes.LocalizedString
	Note            = cvrfTypes.Note
	ProductTree     = cvrfTypes.ProductTree
	Reference       = cvrfTypes.Reference
	Relationship    = cvrfTypes.Relationship
	Remediation     = cvrfTypes.Remediation
	Vulnerability   = cvrfTypes.Vulnerability
)
