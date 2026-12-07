package v1

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type root = ovalTypes.OvalDefinitions

// Definition and the types it is made of are those of the OVAL
// Definitions Model, which the OVAL fetchers share.
type (
	Definition              = ovalTypes.Definition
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
