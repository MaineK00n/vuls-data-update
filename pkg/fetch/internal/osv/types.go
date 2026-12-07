// Package osv holds the types of an OSV record, which the fetchers of the
// sources that publish OSV records share, the GitHub Advisory Database
// included.
//
// The types follow the OSV Schema 1.9.3,
// https://github.com/ossf/osv-schema/blob/v1.9.3/validation/schema.json.
// It only adds to the earlier 1.x versions, so a record of any 1.x version is
// read whole; a member that a later version added says so.
//
// database_specific and ecosystem_specific are left to each database by the
// schema, so they are kept as they are.
package osv

type OSV struct {
	SchemaVersion    string      `json:"schema_version,omitempty"`
	ID               string      `json:"id,omitempty"`
	Modified         string      `json:"modified,omitempty"`
	Published        string      `json:"published,omitempty"`
	Withdrawn        string      `json:"withdrawn,omitempty"`
	Aliases          []string    `json:"aliases,omitempty"`
	Upstream         []string    `json:"upstream,omitempty"` // OSV 1.7.0
	Related          []string    `json:"related,omitempty"`
	Summary          string      `json:"summary,omitempty"`
	Details          string      `json:"details,omitempty"`
	Severity         []Severity  `json:"severity,omitempty"`
	Affected         []Affected  `json:"affected,omitempty"`
	References       []Reference `json:"references,omitempty"`
	Credits          []Credit    `json:"credits,omitempty"`
	DatabaseSpecific any         `json:"database_specific,omitempty"`
}

type Severity struct {
	Type   string `json:"type,omitempty"` // enum: CVSS_V2, CVSS_V3, CVSS_V4, Ubuntu
	Score  string `json:"score,omitempty"`
	Source string `json:"source,omitempty"` // enum: NVD, CNA, SELF. OSV 1.8.0
}

type Affected struct {
	Package           Package    `json:"package,omitzero"`
	Severity          []Severity `json:"severity,omitempty"`
	Ranges            []Range    `json:"ranges,omitempty"`
	Versions          []string   `json:"versions,omitempty"`
	EcosystemSpecific any        `json:"ecosystem_specific,omitempty"`
	DatabaseSpecific  any        `json:"database_specific,omitempty"`
}

type Package struct {
	Ecosystem string `json:"ecosystem,omitempty"`
	Name      string `json:"name,omitempty"`
	PURL      string `json:"purl,omitempty"`
}

type Range struct {
	Type             string  `json:"type,omitempty"` // enum: GIT, SEMVER, ECOSYSTEM
	Repo             string  `json:"repo,omitempty"`
	Events           []Event `json:"events,omitempty"`
	DatabaseSpecific any     `json:"database_specific,omitempty"`
}

type Event struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

type Reference struct {
	Type string `json:"type,omitempty"` // enum: ADVISORY, ARTICLE, DETECTION, DISCUSSION, REPORT, FIX, INTRODUCED, GIT, PACKAGE, EVIDENCE, WEB
	URL  string `json:"url,omitempty"`
}

type Credit struct {
	Name    string   `json:"name,omitempty"`
	Contact []string `json:"contact,omitempty"`
	Type    string   `json:"type,omitempty"` // enum: FINDER, REPORTER, ANALYST, COORDINATOR, REMEDIATION_DEVELOPER, REMEDIATION_REVIEWER, REMEDIATION_VERIFIER, TOOL, SPONSOR, OTHER
}
