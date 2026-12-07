package oval

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type root = ovalTypes.OvalDefinitions

// Definition and the types it is made of are those of the OVAL
// Definitions Model, which the OVAL fetchers share.
type (
	Definition    = ovalTypes.Definition
	RpminfoTest   = ovalTypes.RpminfoTest
	RpminfoObject = ovalTypes.RpminfoObject
	RpminfoState  = ovalTypes.RpminfoState
)
