package oval

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type root = ovalTypes.OvalDefinitions[Generator, Metadata]

// Definition is a definition of the OVAL Definitions Model, which the OVAL
// fetchers share, with Microsoft's metadata. The types it is made of are the
// model's.
type (
	Definition    = ovalTypes.Definition[Metadata]
	RpminfoTest   = ovalTypes.RpminfoTest
	RpminfoObject = ovalTypes.RpminfoObject
	RpminfoState  = ovalTypes.RpminfoState
)

// Generator is a document's generator, with what Microsoft adds at its end.
type Generator struct {
	ovalTypes.Generator
	ContentVersion string `xml:"content_version" json:"content_version,omitempty"`
}

// Metadata is a definition's metadata, with what Microsoft adds at its end.
type Metadata struct {
	ovalTypes.Metadata
	Patchable    string `xml:"patchable" json:"patchable,omitempty"`
	AdvisoryDate string `xml:"advisory_date" json:"advisory_date,omitempty"`
	AdvisoryID   string `xml:"advisory_id" json:"advisory_id,omitempty"`
	Severity     string `xml:"severity" json:"severity,omitempty"`
}
