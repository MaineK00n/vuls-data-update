package oval

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type root = ovalTypes.OvalDefinitions[ovalTypes.Generator, Metadata]

// Definition is a definition of the OVAL Definitions Model, which the OVAL
// fetchers share, with SUSE's metadata. The types it is made of are the
// model's.
type (
	Definition    = ovalTypes.Definition[Metadata]
	Criteria      = ovalTypes.Criteria
	Criterion     = ovalTypes.Criterion
	Tests         = ovalTypes.Tests
	RpminfoTest   = ovalTypes.RpminfoTest
	UnameTest     = ovalTypes.UnameTest
	Objects       = ovalTypes.Objects
	RpminfoObject = ovalTypes.RpminfoObject
	UnameObject   = ovalTypes.UnameObject
	States        = ovalTypes.States
	RpminfoState  = ovalTypes.RpminfoState
	UnameState    = ovalTypes.UnameState
)

// Metadata is a definition's metadata, with what SUSE adds at its end.
type Metadata struct {
	ovalTypes.Metadata
	Advisory Advisory `xml:"advisory" json:"advisory,omitzero"`
}

// Advisory is the advisory element SUSE writes in a definition's metadata.
// OVAL does not define it.
type Advisory struct {
	From     string `xml:"from,attr" json:"from,omitempty"`
	Severity string `xml:"severity" json:"severity,omitempty"`
	Issued   struct {
		Date string `xml:"date,attr" json:"date,omitempty"`
	} `xml:"issued" json:"issued,omitzero"`
	Updated struct {
		Date string `xml:"date,attr" json:"date,omitempty"`
	} `xml:"updated" json:"updated,omitzero"`
	Cve      []CVE `xml:"cve" json:"cve,omitempty"`
	Bugzilla []struct {
		Text string `xml:",chardata" json:"text,omitempty"`
		Href string `xml:"href,attr" json:"href,omitempty"`
		ID   string `xml:"id,attr" json:"id,omitempty"`
	} `xml:"bugzilla" json:"bugzilla,omitempty"`
	AffectedCpeList struct {
		Cpe []string `xml:"cpe" json:"cpe,omitempty"`
	} `xml:"affected_cpe_list" json:"affected_cpe_list,omitzero"`
}

// CVE is a cve element of an advisory.
type CVE struct {
	Text   string `xml:",chardata" json:"text,omitempty"`
	Href   string `xml:"href,attr" json:"href,omitempty"`
	Impact string `xml:"impact,attr" json:"impact,omitempty"`
	Cvss3  string `xml:"cvss3,attr" json:"cvss3,omitempty"`
	Cvss4  string `xml:"cvss4,attr" json:"cvss4,omitempty"`
}
