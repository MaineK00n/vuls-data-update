package oval

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type ovals struct {
	CVE map[string]string `json:"cve,omitempty"`
	PKG map[string]string `json:"pkg,omitempty"`
	USN map[string]string `json:"usn,omitempty"`
}

type (
	cveroot = ovalTypes.OvalDefinitions
	pkgroot = ovalTypes.OvalDefinitions
	usnroot = ovalTypes.OvalDefinitions
)

// The definitions of the CVE, package and USN OVAL documents and the types
// they are made of are those of the OVAL Definitions Model, which the OVAL
// fetchers share.
type (
	CVEDefinition = ovalTypes.Definition
	PKGDefinition = ovalTypes.Definition
	USNDefinition = ovalTypes.Definition
	Criteria      = ovalTypes.Criteria
	Criterion     = ovalTypes.Criterion
	Tests         = ovalTypes.Tests
	Objects       = ovalTypes.Objects
	States        = ovalTypes.States
	Variables     = ovalTypes.Variables
)
