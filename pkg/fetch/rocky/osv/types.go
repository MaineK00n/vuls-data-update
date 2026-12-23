package osv

import osvTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/osv"

// OSV and the types it is made of are those of the OSV schema, which the
// fetchers of OSV records share.
type OSV = osvTypes.OSV

type DatabaseSpecific struct {
	Source string `json:"source,omitempty"`
}
