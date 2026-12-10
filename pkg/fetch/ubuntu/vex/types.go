package vex

import openvexTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/openvex"

// VEX is an OpenVEX document as Ubuntu writes it. It embeds the OpenVEX
// specification's type, which the fetchers of OpenVEX documents share, and
// adds what Ubuntu writes against the specification.
type VEX struct {
	// Ubuntu: a document of the shape Ubuntu wrote until March 2026 holds the
	// members of Document in metadata, not at the top level. Ubuntu has
	// written most of its documents again since, in the shape of the
	// specification.
	Metadata *Document `json:"metadata,omitempty"`

	openvexTypes.VEX
}

// The rest are the OpenVEX specification's types.
type (
	Document      = openvexTypes.Document
	Statement     = openvexTypes.Statement
	Vulnerability = openvexTypes.Vulnerability
	Product       = openvexTypes.Product
	Subcomponent  = openvexTypes.Subcomponent
	Identifiers   = openvexTypes.Identifiers
	Hashes        = openvexTypes.Hashes
)
