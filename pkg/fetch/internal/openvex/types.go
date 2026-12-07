// Package openvex holds the types of an OpenVEX document, which the fetchers
// of the sources that publish OpenVEX documents share.
//
// The types follow the OpenVEX specification 0.2.0,
// https://github.com/openvex/spec/blob/v0.2.0/OPENVEX-SPEC.md, and its JSON
// schema,
// https://github.com/openvex/spec/blob/a68ccd19b15a9604d28ef66ebf33f27a772ba4ec/openvex_json_schema.json.
// A field that reads a source's departure from them names the source.
package openvex

type VEX struct {
	// Ubuntu: a document of the shape Ubuntu wrote until March 2026 holds the
	// members of Document in metadata, not at the top level. Ubuntu has
	// written most of its documents again since, in the shape of the
	// specification.
	Metadata *Document `json:"metadata,omitempty"`

	Document
	Statements []Statement `json:"statements"`
}

// Document holds the members of a document other than its statements. Each
// is omitted when empty, so that a document of Ubuntu's older shape is not
// written with empty ones at the top level.
type Document struct {
	Context     string `json:"@context,omitempty"`
	ID          string `json:"@id,omitempty"`
	Author      string `json:"author,omitempty"`
	Role        string `json:"role,omitempty"`
	Timestamp   string `json:"timestamp,omitempty"`
	LastUpdated string `json:"last_updated,omitempty"`
	Version     *int   `json:"version,omitempty"`
	Tooling     string `json:"tooling,omitempty"`
}

type Statement struct {
	ID                       string        `json:"@id,omitempty"`
	Version                  *int          `json:"version,omitempty"`
	Vulnerability            Vulnerability `json:"vulnerability,omitzero"`
	Timestamp                string        `json:"timestamp,omitempty"`
	LastUpdated              string        `json:"last_updated,omitempty"`
	Products                 []Product     `json:"products,omitempty"`
	Status                   string        `json:"status"` // enum: not_affected, affected, fixed, under_investigation
	Supplier                 string        `json:"supplier,omitempty"`
	StatusNotes              string        `json:"status_notes,omitempty"`
	Justification            string        `json:"justification,omitempty"` // enum: component_not_present, vulnerable_code_not_present, vulnerable_code_not_in_execute_path, vulnerable_code_cannot_be_controlled_by_adversary, inline_mitigations_already_exist
	ImpactStatement          string        `json:"impact_statement,omitempty"`
	ActionStatement          string        `json:"action_statement,omitempty"`
	ActionStatementTimestamp string        `json:"action_statement_timestamp,omitempty"`
}

type Vulnerability struct {
	ID          string   `json:"@id,omitempty"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

// Product is a product of a statement, which the schema calls a component.
type Product struct {
	ID            string         `json:"@id,omitempty"`
	Identifiers   Identifiers    `json:"identifiers,omitzero"`
	Hashes        Hashes         `json:"hashes,omitzero"`
	Subcomponents []Subcomponent `json:"subcomponents,omitempty"`
}

type Subcomponent struct {
	ID          string      `json:"@id,omitempty"`
	Identifiers Identifiers `json:"identifiers,omitzero"`
	Hashes      Hashes      `json:"hashes,omitzero"`
}

type Identifiers struct {
	PURL  string `json:"purl,omitempty"`
	CPE22 string `json:"cpe22,omitempty"`
	CPE23 string `json:"cpe23,omitempty"`
}

type Hashes struct {
	MD5        string `json:"md5,omitempty"`
	SHA1       string `json:"sha1,omitempty"`
	SHA256     string `json:"sha-256,omitempty"`
	SHA384     string `json:"sha-384,omitempty"`
	SHA512     string `json:"sha-512,omitempty"`
	SHA3224    string `json:"sha3-224,omitempty"`
	SHA3256    string `json:"sha3-256,omitempty"`
	SHA3384    string `json:"sha3-384,omitempty"`
	SHA3512    string `json:"sha3-512,omitempty"`
	BLAKE2S256 string `json:"blake2s-256,omitempty"`
	BLAKE2B256 string `json:"blake2b-256,omitempty"`
	BLAKE2B512 string `json:"blake2b-512,omitempty"`
}
