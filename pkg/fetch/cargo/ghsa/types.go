package ghsa

import osvTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/osv"

// GHSA is an advisory of the GitHub Advisory Database, which is an OSV
// record. It and the types it is made of are those of the OSV schema,
// which the fetchers of OSV records share.
type (
	GHSA     = osvTypes.OSV
	Affected = osvTypes.Affected
	Event    = osvTypes.Event
)
