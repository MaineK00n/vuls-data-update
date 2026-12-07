package csaf

import csafTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/csaf"

// CSAF and the types it is made of are those of the CSAF specification,
// which the CSAF fetchers share.
type (
	CSAF            = csafTypes.CSAF
	Acknowledgment  = csafTypes.Acknowledgment
	Branch          = csafTypes.Branch
	Document        = csafTypes.Document
	FullProductName = csafTypes.FullProductName
	Lang            = csafTypes.Lang
	Note            = csafTypes.Note
	ProductGroupID  = csafTypes.ProductGroupID
	ProductID       = csafTypes.ProductID
	ProductTree     = csafTypes.ProductTree
	Reference       = csafTypes.Reference
	Relationship    = csafTypes.Relationship
	Version         = csafTypes.Version
	Vulnerability   = csafTypes.Vulnerability
)

// https://datatracker.ietf.org/doc/html/rfc8322
type feed struct {
	Feed struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Link  []struct {
			Rel  string `json:"rel"`
			Href string `json:"href"`
		} `json:"link"`
		Category []struct {
			Scheme string `json:"scheme"`
			Term   string `json:"term"`
		} `json:"category"`
		Updated string `json:"updated"`
		Entry   []struct {
			ID    string `json:"id"`
			Title string `json:"title"`
			Link  []struct {
				Rel  string `json:"rel"`
				Href string `json:"href"`
			} `json:"link"`
			Published string `json:"published"`
			Updated   string `json:"updated"`
			Summary   struct {
				Content string `json:"content"`
			} `json:"summary"`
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
