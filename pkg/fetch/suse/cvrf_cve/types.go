package cvrf_cve

import (
	"encoding/xml"

	cvrfTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/cvrf"
)

// CVRF is a CVRF document as SUSE writes it for a CVE. It and ProductTree embed
// the CVRF specification's types, which the CVRF fetchers share, and replace
// the members that lead to what SUSE writes against the specification.
type CVRF struct {
	// XMLName is the specification's: encoding/xml leaves that of an embedded
	// type unset, so the root names it again.
	XMLName xml.Name `xml:"cvrfdoc" json:"xml_name,omitzero"`
	cvrfTypes.CVRF
	ProductTree *ProductTree `xml:"ProductTree" json:"product_tree,omitempty"`
}

type ProductTree struct {
	cvrfTypes.ProductTree
	Branch []Branch `xml:"Branch" json:"branch,omitempty"`
}

// Branch is the specification's branch with FullProductName repeated. It is
// written out rather than embedded, as its field Branch would clash with the
// name of an embedded Branch.
type Branch struct {
	Type string `xml:"Type,attr" json:"type,omitempty"` // enum: Vendor, Product Family, Product Name, Product Version, Patch Level, Service Pack, Architecture, Language, Legacy, Specification, Host Name, Realm, Resource
	Name string `xml:"Name,attr" json:"name,omitempty"`
	// SUSE: CVRF gives a branch either one FullProductName or branches, but
	// the CVE documents list every build of a cloud image in the Product Name
	// branch of the image (SLES 15 SP4 CHOST Images for Amazon EC2), one
	// FullProductName each.
	FullProductName []FullProductName `xml:"FullProductName" json:"full_product_name,omitempty"`
	Branch          []Branch          `xml:"Branch" json:"branch,omitempty"`
}

// The rest are the CVRF specification's types.
type (
	FullProductName = cvrfTypes.FullProductName
	LocalizedString = cvrfTypes.LocalizedString
	Note            = cvrfTypes.Note
	Reference       = cvrfTypes.Reference
	Relationship    = cvrfTypes.Relationship
	Remediation     = cvrfTypes.Remediation
	Vulnerability   = cvrfTypes.Vulnerability
)
