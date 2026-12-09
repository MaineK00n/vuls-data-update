package oval

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type root = ovalTypes.OvalDefinitions[ovalTypes.Generator, Metadata]

// Definition is a definition of the OVAL Definitions Model, which the OVAL
// fetchers share, with Photon OS's metadata. The types it is made of are the
// model's.
type (
	Definition    = ovalTypes.Definition[Metadata]
	RpminfoTest   = ovalTypes.RpminfoTest
	RpminfoObject = ovalTypes.RpminfoObject
	RpminfoState  = ovalTypes.RpminfoState
)

// Metadata is a definition's metadata, with what Photon OS adds at its end.
type Metadata struct {
	ovalTypes.Metadata
	Advisory Advisory `xml:"advisory" json:"advisory,omitzero"`
}

// Advisory is the advisory element Photon OS writes in a definition's metadata.
// OVAL does not define it.
type Advisory struct {
	From     string `xml:"from,attr" json:"from,omitempty"`
	Severity string `xml:"severity" json:"severity,omitempty"`
	Rights   string `xml:"rights" json:"rights,omitempty"`
	Issued   struct {
		Date string `xml:"date,attr" json:"date,omitempty"`
	} `xml:"issued" json:"issued,omitzero"`
	Updated struct {
		Date string `xml:"date,attr" json:"date,omitempty"`
	} `xml:"updated" json:"updated,omitzero"`
	Cve []CVE `xml:"cve" json:"cve,omitempty"`
}

// CVE is a cve element of an advisory.
type CVE struct {
	Text string `xml:",chardata" json:"text,omitempty"`
	Href string `xml:"href,attr" json:"href,omitempty"`
}
