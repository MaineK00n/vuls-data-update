package osv

import (
	"time"

	osvTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/osv"
)

// OSV and the types it is made of are those of the OSV schema, which the
// fetchers of OSV records share.
type OSV = osvTypes.OSV

type list []struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
}
