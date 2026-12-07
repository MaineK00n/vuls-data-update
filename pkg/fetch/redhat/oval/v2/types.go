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
