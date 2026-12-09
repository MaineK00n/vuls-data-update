package oval

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type root = ovalTypes.OvalDefinitions[ovalTypes.Generator, Metadata]

// Definition is a definition of the OVAL Definitions Model, which the OVAL
// fetchers share, with Debian's metadata. The types it is made of are the
// model's.
type (
	Definition = ovalTypes.Definition[Metadata]
	Criteria   = ovalTypes.Criteria
	Criterion  = ovalTypes.Criterion
	Tests      = ovalTypes.Tests
	Objects    = ovalTypes.Objects
	States     = ovalTypes.States
)

// Metadata is a definition's metadata, with what Debian adds at its end.
type Metadata struct {
	ovalTypes.Metadata
	Debian Debian `xml:"debian" json:"debian,omitzero"`
}

// Debian is the debian element Debian writes in a definition's metadata.
type Debian struct {
	Moreinfo string `xml:"moreinfo" json:"moreinfo,omitempty"`
	Dsa      string `xml:"dsa" json:"dsa,omitempty"`
	Date     string `xml:"date" json:"date,omitempty"`
}
