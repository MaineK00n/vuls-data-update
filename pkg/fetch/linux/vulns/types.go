package vulns

import (
	"cmp"
	"encoding/json/jsontext"

	cveTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cve"
)

// CVE is a CVE of the Linux kernel CNA's vulns repository: its CVE record,
// together with the commits listed in the files kept beside the record.
type CVE struct {
	ID     string `json:"id"`
	Record Record `json:"record"`

	// SHA1 is the content of <ID>.sha1: the mainline commits that fixed the
	// vulnerability.
	SHA1 []string `json:"sha1,omitempty"`

	// Vulnerable is the content of <ID>.vulnerable: the commits that
	// introduced the vulnerability, where the CNA was told which they are.
	Vulnerable []string `json:"vulnerable,omitempty"`

	// Dyad is the content of <ID>.dyad, written by the CNA's dyad tool.
	Dyad []Dyad `json:"dyad,omitempty"`
}

// Dyad is a line of a .dyad file, which pairs a commit that introduced the
// vulnerability with the commit that fixed it in one branch, each with the
// release it first appeared in. Both halves of a side are "0" where that side
// is not known: a vulnerable side older than the history the tool searched, or
// a fixed side for a branch that has no fix yet.
type Dyad struct {
	VulnerableVersion string `json:"vulnerable_version"`
	VulnerableCommit  string `json:"vulnerable_commit"`
	FixedVersion      string `json:"fixed_version"`
	FixedCommit       string `json:"fixed_commit"`
}

// Record is a CVE record as the kernel CNA writes it. It holds the CVE Record
// Format's types, which the fetchers of CVE records share, but for its
// cveMetadata, which the CNA's CVE JSON 5.0 records write against the format.
// It is written out rather than embedding the format's CVE, whose cveMetadata
// would then be shadowed and written after containers.
type Record struct {
	DataType    string      `json:"dataType"`
	DataVersion string      `json:"dataVersion"`
	CVEMetadata CVEMetadata `json:"cveMetadata"`
	Containers  Containers  `json:"containers"`
}

// CVEMetadata is the format's cveMetadata, with the two members the kernel CNA
// writes against the format in its CVE JSON 5.0 records.
type CVEMetadata struct {
	// cveId is left out when empty, so that a record that spells it cveID is
	// written with that member alone.
	CVEID string `json:"cveId,omitempty"`

	// Linux kernel CNA: cveId, spelled cveID in the CVE JSON 5.0 records of
	// some CVEs rejected in 2024. ID gives the CVE ID whichever spelling a
	// record has.
	CveID string `json:"cveID,omitempty"`

	AssignerOrgID     string  `json:"assignerOrgId"`
	AssignerShortName *string `json:"assignerShortName,omitempty"`
	RequesterUserID   *string `json:"requesterUserId,omitempty"`

	// Linux kernel CNA: serial is a string in the CVE JSON 5.0 records, where
	// the format has a number, so it is kept as it is written.
	Serial jsontext.Value `json:"serial,omitzero"`

	State         string  `json:"state"`
	DatePublished *string `json:"datePublished,omitempty"`
	DateUpdated   *string `json:"dateUpdated,omitempty"`
	DateReserved  *string `json:"dateReserved,omitempty"`
	DateRejected  *string `json:"dateRejected,omitempty"`
}

// ID returns the CVE ID of the record, from cveId or, in a record that spells
// it so, from cveID.
func (m CVEMetadata) ID() string {
	return cmp.Or(m.CVEID, m.CveID)
}

// The rest are the CVE Record Format's types. In the kernel CNA's products,
// programFiles names the files the fixing commits change, relative to the top
// of the kernel tree.
type (
	Containers       = cveTypes.Containers
	CNA              = cveTypes.CNA
	ADP              = cveTypes.ADP
	ProviderMetadata = cveTypes.ProviderMetadata
	Description      = cveTypes.Description
	SupportingMedia  = cveTypes.SupportingMedia
	Product          = cveTypes.Product
	CPEApplicability = cveTypes.CPEApplicability
	CPENode          = cveTypes.CPENode
	CPEMatch         = cveTypes.CPEMatch
	ProblemType      = cveTypes.ProblemType
	Impact           = cveTypes.Impact
	Metric           = cveTypes.Metric
	CVSSv2           = cveTypes.CVSSv2
	CVSSv30          = cveTypes.CVSSv30
	CVSSv31          = cveTypes.CVSSv31
	CVSSv40          = cveTypes.CVSSv40
	SSVC             = cveTypes.SSVC
	KEV              = cveTypes.KEV
	Reference        = cveTypes.Reference
	Timeline         = cveTypes.Timeline
	Credits          = cveTypes.Credits
	TaxonomyMappings = cveTypes.TaxonomyMappings
)
