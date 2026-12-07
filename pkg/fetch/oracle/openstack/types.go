package openstack

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type root = ovalTypes.OvalDefinitions

// Definition and the types it is made of are those of the OVAL
// Definitions Model, which the OVAL fetchers share.
type (
	Definition              = ovalTypes.Definition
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
