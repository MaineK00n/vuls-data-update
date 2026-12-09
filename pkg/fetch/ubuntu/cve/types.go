package cve

import "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/types/optional"

// The types follow CVEsAPISchema of the Ubuntu Security API
// (https://github.com/canonical/ubuntu-com-security-api/blob/main/webapp/schemas.py),
// and are meant to write a record back as the API gave it.
//
// The API writes every field of a CVE, null included, so a field it allows to
// be null is a pointer without omitzero: null stays null and "" stays "". A
// field it may leave out, as in the impact it keeps as stored JSON and the
// notices it loads only in part, is an optional.Value tagged omitzero: absent
// stays absent and null stays null, while "", 0, false and [] are kept.

type response struct {
	Cves         []CVE `json:"cves"`
	Limit        int   `json:"limit"`
	Offset       int   `json:"offset"`
	TotalResults int   `json:"total_results"`
}

type CVE struct {
	ID                string               `json:"id"`
	Published         *string              `json:"published"`
	UpdatedAt         *string              `json:"updated_at"`
	Description       *string              `json:"description"`
	UbuntuDescription *string              `json:"ubuntu_description"`
	Notes             []Note               `json:"notes"`
	Codename          *string              `json:"codename"`
	Priority          *string              `json:"priority"`
	CVSS3             *float64             `json:"cvss3"`
	HeadlineCVSS      *HeadlineCVSS        `json:"headline_cvss"`
	Impact            *Impact              `json:"impact"`
	Status            *string              `json:"status"`
	Mitigation        *string              `json:"mitigation"`
	References        []string             `json:"references"`
	Bugs              *[]string            `json:"bugs"`
	Patches           *map[string][]string `json:"patches"`
	Tags              *map[string][]string `json:"tags"`
	Packages          []Package            `json:"packages"`
	NoticesIDs        []string             `json:"notices_ids"`
	Notices           []Notice             `json:"notices"`
}

type Note struct {
	Author string `json:"author"`
	Note   string `json:"note"`
}

type HeadlineCVSS struct {
	Version      optional.Value[string]  `json:"version,omitzero"`
	Source       optional.Value[string]  `json:"source,omitzero"`
	BaseScore    optional.Value[float64] `json:"baseScore,omitzero"`
	BaseSeverity optional.Value[string]  `json:"baseSeverity,omitzero"`
}

type Impact struct {
	BaseMetricV3 optional.Value[BaseMetricV3] `json:"baseMetricV3,omitzero"`
	BaseMetricV4 optional.Value[BaseMetricV4] `json:"baseMetricV4,omitzero"`
}

type BaseMetricV3 struct {
	CVSSV3              optional.Value[CVSSV3]               `json:"cvssV3,omitzero"`
	Sources             optional.Value[[]BaseMetricV3Source] `json:"sources,omitzero"`
	ExploitabilityScore optional.Value[float64]              `json:"exploitabilityScore,omitzero"`
	ImpactScore         optional.Value[float64]              `json:"impactScore,omitzero"`
}

type BaseMetricV3Source struct {
	Source string                 `json:"source"`
	CVSSV3 optional.Value[CVSSV3] `json:"cvssV3,omitzero"`
}

type CVSSV3 struct {
	Version               optional.Value[string]  `json:"version,omitzero"`
	VectorString          optional.Value[string]  `json:"vectorString,omitzero"`
	AttackVector          optional.Value[string]  `json:"attackVector,omitzero"`
	AttackComplexity      optional.Value[string]  `json:"attackComplexity,omitzero"`
	PrivilegesRequired    optional.Value[string]  `json:"privilegesRequired,omitzero"`
	UserInteraction       optional.Value[string]  `json:"userInteraction,omitzero"`
	Scope                 optional.Value[string]  `json:"scope,omitzero"`
	ConfidentialityImpact optional.Value[string]  `json:"confidentialityImpact,omitzero"`
	IntegrityImpact       optional.Value[string]  `json:"integrityImpact,omitzero"`
	AvailabilityImpact    optional.Value[string]  `json:"availabilityImpact,omitzero"`
	BaseScore             optional.Value[float64] `json:"baseScore,omitzero"`
	BaseSeverity          optional.Value[string]  `json:"baseSeverity,omitzero"`
}

type BaseMetricV4 struct {
	CVSSV4  optional.Value[CVSSV4]               `json:"cvssV4,omitzero"`
	Sources optional.Value[[]BaseMetricV4Source] `json:"sources,omitzero"`
}

type BaseMetricV4Source struct {
	Source string                 `json:"source"`
	CVSSV4 optional.Value[CVSSV4] `json:"cvssV4,omitzero"`
}

type CVSSV4 struct {
	Version                         optional.Value[string]                     `json:"version,omitzero"`
	VectorString                    optional.Value[string]                     `json:"vectorString,omitzero"`
	BaseMetrics                     optional.Value[CVSSV4BaseMetrics]          `json:"baseMetrics,omitzero"`
	SupplementalMetrics             optional.Value[CVSSV4SupplementalMetrics]  `json:"supplementalMetrics,omitzero"`
	EnvironmentalMetrics            optional.Value[CVSSV4EnvironmentalMetrics] `json:"environmentalMetrics,omitzero"`
	ThreatMetrics                   optional.Value[CVSSV4ThreatMetrics]        `json:"threatMetrics,omitzero"`
	BaseScore                       optional.Value[float64]                    `json:"baseScore,omitzero"`
	BaseSeverity                    optional.Value[string]                     `json:"baseSeverity,omitzero"`
	BaseEnvironmentalScore          optional.Value[float64]                    `json:"baseEnvironmentalScore,omitzero"`
	BaseEnvironmentalSeverity       optional.Value[string]                     `json:"baseEnvironmentalSeverity,omitzero"`
	BaseThreatScore                 optional.Value[float64]                    `json:"baseThreatScore,omitzero"`
	BaseThreatSeverity              optional.Value[string]                     `json:"baseThreatSeverity,omitzero"`
	BaseThreatEnvironmentalScore    optional.Value[float64]                    `json:"baseThreatEnvironmentalScore,omitzero"`
	BaseThreatEnvironmentalSeverity optional.Value[string]                     `json:"baseThreatEnvironmentalSeverity,omitzero"`
}

// CVSSV4BaseMetrics is also the shape of the modified base metrics in
// CVSSV4EnvironmentalMetrics.
type CVSSV4BaseMetrics struct {
	ExploitabilityMetrics         optional.Value[CVSSV4ExploitabilityMetrics] `json:"exploitabilityMetrics,omitzero"`
	VulnerableSystemImpactMetrics optional.Value[CVSSV4SystemImpactMetrics]   `json:"vulnerableSystemImpactMetrics,omitzero"`
	SubsequentSystemImpactMetrics optional.Value[CVSSV4SystemImpactMetrics]   `json:"subsequentSystemImpactMetrics,omitzero"`
}

type CVSSV4ExploitabilityMetrics struct {
	AttackVector       optional.Value[string] `json:"attackVector,omitzero"`
	AttackComplexity   optional.Value[string] `json:"attackComplexity,omitzero"`
	AttackRequirements optional.Value[string] `json:"attackRequirements,omitzero"`
	PrivilegesRequired optional.Value[string] `json:"privilegesRequired,omitzero"`
	UserInteraction    optional.Value[string] `json:"userInteraction,omitzero"`
}

type CVSSV4SystemImpactMetrics struct {
	ConfidentialityImpact optional.Value[string] `json:"confidentialityImpact,omitzero"`
	IntegrityImpact       optional.Value[string] `json:"integrityImpact,omitzero"`
	AvailabilityImpact    optional.Value[string] `json:"availabilityImpact,omitzero"`
}

type CVSSV4SupplementalMetrics struct {
	Safety                      optional.Value[string] `json:"safety,omitzero"`
	Automatable                 optional.Value[string] `json:"automatable,omitzero"`
	Recovery                    optional.Value[string] `json:"recovery,omitzero"`
	ValueDensity                optional.Value[string] `json:"valueDensity,omitzero"`
	VulnerabilityResponseEffort optional.Value[string] `json:"vulnerabilityResponseEffort,omitzero"`
	ProviderUrgency             optional.Value[string] `json:"providerUrgency,omitzero"`
}

type CVSSV4EnvironmentalMetrics struct {
	ModifiedBaseMetrics  optional.Value[CVSSV4BaseMetrics]          `json:"modifiedBaseMetrics,omitzero"`
	SecurityRequirements optional.Value[CVSSV4SecurityRequirements] `json:"securityRequirements,omitzero"`
}

type CVSSV4SecurityRequirements struct {
	ConfidentialityRequirements optional.Value[string] `json:"confidentialityRequirements,omitzero"`
	IntegrityRequirements       optional.Value[string] `json:"integrityRequirements,omitzero"`
	AvailabilityRequirements    optional.Value[string] `json:"availabilityRequirements,omitzero"`
}

type CVSSV4ThreatMetrics struct {
	ExploitMaturity optional.Value[string] `json:"exploitMaturity,omitzero"`
}

type Package struct {
	Name     string   `json:"name"`
	Source   string   `json:"source"`
	Ubuntu   string   `json:"ubuntu"`
	Debian   string   `json:"debian"`
	Statuses []Status `json:"statuses"`
}

type Status struct {
	ReleaseCodename string  `json:"release_codename"`
	Status          string  `json:"status"`
	Description     *string `json:"description"`
	Component       *string `json:"component"`
	Pocket          *string `json:"pocket"`
}

// Notice is a notice as a CVE carries it, which the API loads only in part:
// a field it leaves out is left out here too.
type Notice struct {
	ID              string                                      `json:"id"`
	Title           optional.Value[string]                      `json:"title,omitzero"`
	Summary         optional.Value[string]                      `json:"summary,omitzero"`
	Instructions    optional.Value[string]                      `json:"instructions,omitzero"`
	References      optional.Value[[]string]                    `json:"references,omitzero"`
	Published       optional.Value[string]                      `json:"published,omitzero"`
	Description     optional.Value[string]                      `json:"description,omitzero"`
	IsHidden        optional.Value[bool]                        `json:"is_hidden,omitzero"`
	ReleasePackages optional.Value[map[string][]ReleasePackage] `json:"release_packages,omitzero"`
	Type            optional.Value[string]                      `json:"type,omitzero"`
	CVEsIDs         optional.Value[[]string]                    `json:"cves_ids,omitzero"`
}

type ReleasePackage struct {
	Name        string                 `json:"name"`
	Version     string                 `json:"version"`
	Description optional.Value[string] `json:"description,omitzero"`
	IsSource    bool                   `json:"is_source"`
	IsVisible   optional.Value[bool]   `json:"is_visible,omitzero"`
	SourceLink  optional.Value[string] `json:"source_link,omitzero"`
	VersionLink optional.Value[string] `json:"version_link,omitzero"`
	Pocket      optional.Value[string] `json:"pocket,omitzero"`
	PackageType optional.Value[string] `json:"package_type,omitzero"`
	Channel     optional.Value[string] `json:"channel,omitzero"`
}
