package v2

import (
	"time"

	ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"
)

type feed struct {
	Feed struct {
		ID      string `json:"id"`
		Title   string `json:"title"`
		Updated string `json:"updated"`
		Entry   []struct {
			ID    string `json:"id"`
			Title string `json:"title"`
			Link  []struct {
				Href   string `json:"href"`
				Length int    `json:"length"`
			} `json:"link"`
			Updated time.Time `json:"updated"`
			Content struct {
				Type string `json:"type"`
				Src  string `json:"src"`
			} `json:"content"`
			Format struct {
				Schema  string `json:"schema"`
				Version string `json:"version"`
			} `json:"format"`
		} `json:"entry"`
	} `json:"feed"`
}

type root = ovalTypes.OvalDefinitions[Generator, Metadata]

// Definition is a definition of the OVAL Definitions Model, which the OVAL
// fetchers share, with Red Hat's metadata. The types it is made of are the
// model's.
type (
	Definition              = ovalTypes.Definition[Metadata]
	Criteria                = ovalTypes.Criteria
	Criterion               = ovalTypes.Criterion
	Tests                   = ovalTypes.Tests
	RpminfoTest             = ovalTypes.RpminfoTest
	UnameTest               = ovalTypes.UnameTest
	Textfilecontent54Test   = ovalTypes.Textfilecontent54Test
	RpmverifyfileTest       = ovalTypes.RpmverifyfileTest
	Objects                 = ovalTypes.Objects
	RpminfoObject           = ovalTypes.RpminfoObject
	UnameObject             = ovalTypes.UnameObject
	Textfilecontent54Object = ovalTypes.Textfilecontent54Object
	RpmverifyfileObject     = ovalTypes.RpmverifyfileObject
	States                  = ovalTypes.States
	RpminfoState            = ovalTypes.RpminfoState
	UnameState              = ovalTypes.UnameState
	Textfilecontent54State  = ovalTypes.Textfilecontent54State
	RpmverifyfileState      = ovalTypes.RpmverifyfileState
	Variables               = ovalTypes.Variables
	LocalVariable           = ovalTypes.LocalVariable
)

// Generator is a document's generator, with what Red Hat adds at its end.
type Generator struct {
	ovalTypes.Generator
	ContentVersion string `xml:"content_version" json:"content_version,omitempty"`
}

// Metadata is a definition's metadata, with what Red Hat adds at its end.
type Metadata struct {
	ovalTypes.Metadata
	Advisory Advisory `xml:"advisory" json:"advisory,omitzero"`
}

// Advisory is the advisory element Red Hat writes in a definition's metadata.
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
	Cve      []CVE `xml:"cve" json:"cve,omitempty"`
	Bugzilla []struct {
		Text string `xml:",chardata" json:"text,omitempty"`
		Href string `xml:"href,attr" json:"href,omitempty"`
		ID   string `xml:"id,attr" json:"id,omitempty"`
	} `xml:"bugzilla" json:"bugzilla,omitempty"`
	Affected struct {
		Resolution []struct {
			State     string   `xml:"state,attr" json:"state,omitempty"`
			Component []string `xml:"component" json:"component,omitempty"`
		} `xml:"resolution" json:"resolution,omitempty"`
	} `xml:"affected" json:"affected,omitzero"`
	AffectedCpeList struct {
		Cpe []string `xml:"cpe" json:"cpe,omitempty"`
	} `xml:"affected_cpe_list" json:"affected_cpe_list,omitzero"`
}

// CVE is a cve element of an advisory.
type CVE struct {
	Text   string `xml:",chardata" json:"text,omitempty"`
	Href   string `xml:"href,attr" json:"href,omitempty"`
	Public string `xml:"public,attr" json:"public,omitempty"`
	Impact string `xml:"impact,attr" json:"impact,omitempty"`
	Cwe    string `xml:"cwe,attr" json:"cwe,omitempty"`
	Cvss2  string `xml:"cvss2,attr" json:"cvss2,omitempty"`
	Cvss3  string `xml:"cvss3,attr" json:"cvss3,omitempty"`
}
