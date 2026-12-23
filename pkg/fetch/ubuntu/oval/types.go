package oval

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type ovals struct {
	CVE map[string]string `json:"cve,omitempty"`
	PKG map[string]string `json:"pkg,omitempty"`
	USN map[string]string `json:"usn,omitempty"`
}

type (
	cveroot = ovalTypes.OvalDefinitions[Generator, Metadata]
	pkgroot = ovalTypes.OvalDefinitions[Generator, Metadata]
	usnroot = ovalTypes.OvalDefinitions[Generator, Metadata]
)

// The definitions of the CVE, package and USN OVAL documents are those of the
// OVAL Definitions Model, which the OVAL fetchers share, with Ubuntu's
// metadata. The types they are made of are the model's.
type (
	CVEDefinition = ovalTypes.Definition[Metadata]
	PKGDefinition = ovalTypes.Definition[Metadata]
	USNDefinition = ovalTypes.Definition[Metadata]
	Criteria      = ovalTypes.Criteria
	Criterion     = ovalTypes.Criterion
	Tests         = ovalTypes.Tests
	Objects       = ovalTypes.Objects
	States        = ovalTypes.States
	Variables     = ovalTypes.Variables
)

// Generator is a document's generator, with what Ubuntu adds at its end.
type Generator struct {
	ovalTypes.Generator
	TermsOfUse string `xml:"terms_of_use" json:"terms_of_use,omitempty"`
}

// Metadata is a definition's metadata, with what Ubuntu adds at its end.
type Metadata struct {
	ovalTypes.Metadata
	Advisory Advisory `xml:"advisory" json:"advisory,omitzero"`
}

// Advisory is the advisory element Ubuntu writes in a definition's metadata.
// OVAL does not define it.
type Advisory struct {
	From     string `xml:"from,attr" json:"from,omitempty"`
	Severity string `xml:"severity" json:"severity,omitempty"`
	Rights   string `xml:"rights" json:"rights,omitempty"`
	Issued   struct {
		Date string `xml:"date,attr" json:"date,omitempty"`
	} `xml:"issued" json:"issued,omitzero"`
	Cve             []CVE    `xml:"cve" json:"cve,omitempty"`
	Bug             []string `xml:"bug" json:"bug,omitempty"`
	Ref             []string `xml:"ref" json:"ref,omitempty"`
	PublicDate      string   `xml:"public_date" json:"public_date,omitempty"`
	PublicDateAtUsn string   `xml:"public_date_at_usn" json:"public_date_at_usn,omitempty"`
	Crd             string   `xml:"crd" json:"crd,omitempty"`
	AssignedTo      string   `xml:"assigned_to" json:"assigned_to,omitempty"`
	DiscoveredBy    string   `xml:"discovered_by" json:"discovered_by,omitempty"`
	DiscoverdBy     string   `xml:"discoverd_by" json:"discoverd_by,omitempty"` // discovered_by, misspelt
	Component       string   `xml:"component" json:"component,omitempty"`
	CurrentVersion  string   `xml:"current_version" json:"current_version,omitempty"`
}

// CVE is a cve element of an advisory.
type CVE struct {
	Text         string `xml:",chardata" json:"text,omitempty"`
	Href         string `xml:"href,attr" json:"href,omitempty"`
	Public       string `xml:"public,attr" json:"public,omitempty"`
	Priority     string `xml:"priority,attr" json:"priority,omitempty"`
	Severity     string `xml:"severity,attr" json:"severity,omitempty"`
	CvssScore    string `xml:"cvss_score,attr" json:"cvss_score,omitempty"`
	CvssVector   string `xml:"cvss_vector,attr" json:"cvss_vector,omitempty"`
	CvssSeverity string `xml:"cvss_severity,attr" json:"cvss_severity,omitempty"`
	Usns         string `xml:"usns,attr" json:"usns,omitempty"`
	TestRef      string `xml:"test_ref,attr" json:"test_ref,omitempty"`
}
