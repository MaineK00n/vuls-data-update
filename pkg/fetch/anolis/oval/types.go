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

type root = ovalTypes.OvalDefinitions[ovalTypes.Generator, Metadata]

// Definition is a definition of the OVAL Definitions Model, which the OVAL
// fetchers share, with Anolis OS's metadata. The types it is made of are the
// model's.
type (
	Definition = ovalTypes.Definition[Metadata]
	Criteria   = ovalTypes.Criteria
	Criterion  = ovalTypes.Criterion
	Tests      = ovalTypes.Tests
	Objects    = ovalTypes.Objects
	States     = ovalTypes.States
)

// Metadata is a definition's metadata, with what Anolis OS adds at its end.
type Metadata struct {
	ovalTypes.Metadata
	Advisory Advisory `xml:"advisory" json:"advisory,omitzero"`
}

// Advisory is the advisory element Anolis OS writes in a definition's metadata.
// OVAL does not define it.
type Advisory struct {
	From     string `xml:"from,attr" json:"from,omitempty"`
	Severity string `xml:"severity" json:"severity,omitempty"`
	Rights   string `xml:"rights" json:"rights,omitempty"`
	Issued   struct {
		Date string `xml:"date,attr" json:"date,omitempty"`
	} `xml:"issued" json:"issued,omitzero"`
	Updated struct {
		Date string `xml:"date,attr" json:"date,omitempty"`
	} `xml:"updated" json:"updated,omitzero"`
	Cve             []CVE `xml:"cve" json:"cve,omitempty"`
	AffectedCpeList struct {
		Cpe []string `xml:"cpe" json:"cpe,omitempty"`
	} `xml:"affected_cpe_list" json:"affected_cpe_list,omitzero"`
}

// CVE is a cve element of an advisory.
type CVE struct {
	Text   string `xml:",chardata" json:"text,omitempty"`
	Href   string `xml:"href,attr" json:"href,omitempty"`
	Public string `xml:"public,attr" json:"public,omitempty"`
	Impact string `xml:"impact,attr" json:"impact,omitempty"`
	Cwe    string `xml:"cwe,attr" json:"cwe,omitempty"`
	Cvss3  string `xml:"cvss3,attr" json:"cvss3,omitempty"`
}
