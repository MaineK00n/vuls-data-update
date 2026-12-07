package oval

import ovalTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"

type list struct {
	Status struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"status"`
	Data struct {
		Total     int `json:"total"`
		PageNum   int `json:"page_num"`
		TotalPage int `json:"total_page"`
		PageSize  int `json:"page_size"`
		Previous  any `json:"previous"`
		Next      any `json:"next"`
		Data      []struct {
			Name     string  `json:"name"`
			Size     float64 `json:"size"`
			Modified string  `json:"modified"`
			IsDir    bool    `json:"is_dir"`
		} `json:"data"`
	} `json:"data"`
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
