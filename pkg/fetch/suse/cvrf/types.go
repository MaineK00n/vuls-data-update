package cvrf

import cvrfTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cvrf"

// CVRF and the types it is made of are those of the CVRF specification, which
// the CVRF fetchers share. They read the image advisories (SUSE-IU) whole too,
// though those declare CVRF 1.2 and write the ScoreSet of CVRF 1.1, with CVSS
// v2 vectors: the shared types hold both versions.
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
