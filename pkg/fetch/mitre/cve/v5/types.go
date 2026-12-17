package v5

import (
	"encoding/json/jsontext"
	"encoding/json/v2"

	"github.com/pkg/errors"

	cveTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cve"
)

// CVE is a CVE record as the CVE List holds it. It and the types below hold
// the CVE Record Format's types, which the fetchers of CVE records share, and
// replace the members that lead to what CNAs write against the format. It is
// written out rather than embedding the format's CVE, whose own containers
// would be shadowed by the ones below, stay empty, and still take up room in
// each of the records Fetch holds before it writes them.
type CVE struct {
	DataType    string      `json:"dataType"`
	DataVersion string      `json:"dataVersion"`
	CVEMetadata CVEMetadata `json:"cveMetadata"`
	Containers  Containers  `json:"containers"`
}

type Containers struct {
	CNA CNA   `json:"cna"`
	ADP []ADP `json:"adp,omitempty"`
}

// CNA is the format's container of the CNA, written out rather than embedded:
// encoding/json/v2 does not embed a type with unmarshal methods, and that
// container has one to keep only its x_ members.
type CNA struct {
	ProviderMetadata ProviderMetadata   `json:"providerMetadata"`
	Title            *string            `json:"title,omitempty"`
	Descriptions     []Description      `json:"descriptions,omitempty"`
	Affected         []Product          `json:"affected,omitempty"`
	CPEApplicability []CPEApplicability `json:"cpeApplicability,omitempty"`
	ProblemTypes     []ProblemType      `json:"problemTypes,omitempty"`
	Impacts          []Impact           `json:"impacts,omitempty"`
	Metrics          []Metric           `json:"metrics,omitempty"`
	Workarounds      []Description      `json:"workarounds,omitempty"`
	Solutions        []Description      `json:"solutions,omitempty"`
	Exploits         []Description      `json:"exploits,omitempty"`
	Configurations   []Description      `json:"configurations,omitempty"`
	References       []Reference        `json:"references,omitempty"`
	Timeline         Timeline           `json:"timeline,omitempty"`
	Credits          Credits            `json:"credits,omitempty"`
	Source           any                `json:"source,omitempty"`
	Tags             []string           `json:"tags,omitempty"`
	TaxonomyMappings TaxonomyMappings   `json:"taxonomyMappings,omitzero"`
	DateAssigned     *string            `json:"dateAssigned,omitempty"`
	DatePublic       *string            `json:"datePublic,omitempty"`
	RejectedReasons  []Description      `json:"rejectedReasons,omitempty"`
	ReplacedBy       []string           `json:"replacedBy,omitempty"`

	// Extensions holds, by name, the members whose names match ^x_[^.]*$,
	// which the format leaves to the CNA.
	Extensions map[string]jsontext.Value `json:",embed"`
}

// UnmarshalJSONFrom reads the container as the format's container is read: of
// the members the format does not name, it keeps those in Extensions and
// skips any other.
func (c *CNA) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	type container CNA // without the method, which would call itself
	if err := json.UnmarshalDecode(dec, (*container)(c)); err != nil {
		return errors.Wrap(err, "unmarshal cna container")
	}
	c.Extensions = cveTypes.Extensions(c.Extensions)
	return nil
}

// Product is the format's product, written out rather than embedded: an
// embedded Product would itself be the field named Product, and the product's
// name would then be Product.Product. The fields that hold what CNAs write
// come last, so the members are written in the format's order.
type Product struct {
	Vendor          *string  `json:"vendor,omitempty"`
	Product         *string  `json:"product,omitempty"`
	CollectionURL   *string  `json:"collectionURL,omitempty"`
	PackageName     *string  `json:"packageName,omitempty"`
	Cpes            []string `json:"cpes,omitempty"`
	Modules         []string `json:"modules,omitempty"`
	ProgramFiles    []string `json:"programFiles,omitempty"`
	ProgramRoutines []struct {
		Name string `json:"name"`
	} `json:"programRoutines,omitempty"`
	Platforms     []string `json:"platforms,omitempty"`
	Repo          *string  `json:"repo,omitempty"`
	DefaultStatus *string  `json:"defaultStatus,omitempty"`
	Versions      []struct {
		Status          string  `json:"status"`
		VersionType     *string `json:"versionType,omitempty"`
		Version         string  `json:"version"`
		LessThan        *string `json:"lessThan,omitempty"`
		LessThanOrEqual *string `json:"lessThanOrEqual,omitempty"`
		Changes         []struct {
			At     string `json:"at"`
			Status string `json:"status"`
		} `json:"changes,omitempty"`
	} `json:"versions,omitempty"`
	PackageURL *string `json:"packageURL,omitempty"`

	// Autodesk: cpes, named cpe.
	CPE []string `json:"cpe,omitempty"`

	// IBM: x_ members, which the format allows in a container but not in a
	// product.
	XEdition   jsontext.Value `json:"x_edition,omitzero"`
	XSWEdition jsontext.Value `json:"x_SWEdition,omitzero"`
}

type CPEApplicability struct {
	cveTypes.CPEApplicability
	Nodes []CPENode `json:"nodes"`
}

type CPENode struct {
	cveTypes.CPENode

	// RTI: negate, misspelled.
	Negated *bool `json:"negated,omitempty"`
}

// The rest are the CVE Record Format's types. An ADP container keeps the
// format's products and nodes: the members above are what three CNAs write in
// their own containers, and the audit of #625 would report one an ADP wrote.
type (
	ADP              = cveTypes.ADP
	SupportingMedia  = cveTypes.SupportingMedia
	CPEMatch         = cveTypes.CPEMatch
	CVEMetadata      = cveTypes.CVEMetadata
	ProviderMetadata = cveTypes.ProviderMetadata
	Description      = cveTypes.Description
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
