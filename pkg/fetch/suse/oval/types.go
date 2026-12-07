package oval

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type root = ovalTypes.OvalDefinitions

// Definition and the types it is made of are those of the OVAL
// Definitions Model, which the OVAL fetchers share.
type (
	Definition    = ovalTypes.Definition
	CVE           = ovalTypes.CVE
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
