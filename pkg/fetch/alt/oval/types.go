package oval

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type branches struct {
	Length   int      `json:"length"`
	Branches []string `json:"branches"`
}

type root = ovalTypes.OvalDefinitions

// Definition and the types it is made of are those of the OVAL
// Definitions Model, which the OVAL fetchers share.
type (
	Definition = ovalTypes.Definition
	Criteria   = ovalTypes.Criteria
	Criterion  = ovalTypes.Criterion
	Tests      = ovalTypes.Tests
	Objects    = ovalTypes.Objects
	States     = ovalTypes.States
)
