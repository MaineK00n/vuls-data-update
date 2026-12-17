package openstack

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type root = ovalTypes.OvalDefinitions[ovalTypes.Generator, Metadata]

// Definition is a definition of the OVAL Definitions Model, which the OVAL
// fetchers share, with Oracle's metadata. The types it is made of are the
// model's.
type (
	Definition              = ovalTypes.Definition[Metadata]
	Criteria                = ovalTypes.Criteria
	Criterion               = ovalTypes.Criterion
	RpminfoTest             = ovalTypes.RpminfoTest
	Textfilecontent54Test   = ovalTypes.Textfilecontent54Test
	Tests                   = ovalTypes.Tests
	RpminfoObject           = ovalTypes.RpminfoObject
	Textfilecontent54Object = ovalTypes.Textfilecontent54Object
	Objects                 = ovalTypes.Objects
	RpminfoState            = ovalTypes.RpminfoState
	Textfilecontent54State  = ovalTypes.Textfilecontent54State
	States                  = ovalTypes.States
)

// Metadata is a definition's metadata, with what Oracle adds at its end.
type Metadata struct {
	ovalTypes.Metadata
	Advisory Advisory `xml:"advisory" json:"advisory,omitzero"`
}

// Advisory is the advisory element Oracle writes in a definition's metadata.
// OVAL does not define it.
type Advisory struct {
	Severity string `xml:"severity" json:"severity,omitempty"`
	Rights   string `xml:"rights" json:"rights,omitempty"`
	Issued   struct {
		Date string `xml:"date,attr" json:"date,omitempty"`
	} `xml:"issued" json:"issued,omitzero"`
	Cve             []CVE `xml:"cve" json:"cve,omitempty"`
	AffectedCpeList struct {
		Cpe []string `xml:"cpe" json:"cpe,omitempty"`
	} `xml:"affected_cpe_list" json:"affected_cpe_list,omitzero"`
}

// CVE is a cve element of an advisory.
type CVE struct {
	Text   string `xml:",chardata" json:"text,omitempty"`
	Href   string `xml:"href,attr" json:"href,omitempty"`
	Public string `xml:"public,attr" json:"public,omitempty"`
	Cvss2  string `xml:"cvss2,attr" json:"cvss2,omitempty"`
	Cvss3  string `xml:"cvss3,attr" json:"cvss3,omitempty"`
}
