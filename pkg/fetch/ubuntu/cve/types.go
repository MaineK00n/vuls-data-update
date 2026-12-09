package cve

// The types follow CVEsAPISchema of the Ubuntu Security API
// (https://github.com/canonical/ubuntu-com-security-api/blob/main/webapp/schemas.py),
// and are meant to write a record back as the API gave it.
//
// The API writes every field of a CVE, null included, so a field it allows to
// be null is a pointer without omitzero: null stays null and "" stays "". A
// field it may leave out, as in the impact it keeps as stored JSON and the
// notices it loads only in part, is a pointer or slice with omitzero: absent
// stays absent, while "", 0, false and [] are kept.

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
	Version      *string  `json:"version,omitzero"`
	Source       *string  `json:"source,omitzero"`
	BaseScore    *float64 `json:"baseScore,omitzero"`
	BaseSeverity *string  `json:"baseSeverity,omitzero"`
}

type Impact struct {
	BaseMetricV3 *BaseMetricV3 `json:"baseMetricV3,omitzero"`
	BaseMetricV4 *BaseMetricV4 `json:"baseMetricV4,omitzero"`
}

type BaseMetricV3 struct {
	CVSSV3              *CVSSV3              `json:"cvssV3,omitzero"`
	Sources             []BaseMetricV3Source `json:"sources,omitzero"`
	ExploitabilityScore *float64             `json:"exploitabilityScore,omitzero"`
	ImpactScore         *float64             `json:"impactScore,omitzero"`
}

type BaseMetricV3Source struct {
	Source string  `json:"source"`
	CVSSV3 *CVSSV3 `json:"cvssV3,omitzero"`
}

type CVSSV3 struct {
	Version               *string  `json:"version,omitzero"`
	VectorString          *string  `json:"vectorString,omitzero"`
	AttackVector          *string  `json:"attackVector,omitzero"`
	AttackComplexity      *string  `json:"attackComplexity,omitzero"`
	PrivilegesRequired    *string  `json:"privilegesRequired,omitzero"`
	UserInteraction       *string  `json:"userInteraction,omitzero"`
	Scope                 *string  `json:"scope,omitzero"`
	ConfidentialityImpact *string  `json:"confidentialityImpact,omitzero"`
	IntegrityImpact       *string  `json:"integrityImpact,omitzero"`
	AvailabilityImpact    *string  `json:"availabilityImpact,omitzero"`
	BaseScore             *float64 `json:"baseScore,omitzero"`
	BaseSeverity          *string  `json:"baseSeverity,omitzero"`
}

type BaseMetricV4 struct {
	CVSSV4  *CVSSV4              `json:"cvssV4,omitzero"`
	Sources []BaseMetricV4Source `json:"sources,omitzero"`
}

type BaseMetricV4Source struct {
	Source string  `json:"source"`
	CVSSV4 *CVSSV4 `json:"cvssV4,omitzero"`
}

type CVSSV4 struct {
	Version                         *string                     `json:"version,omitzero"`
	VectorString                    *string                     `json:"vectorString,omitzero"`
	BaseMetrics                     *CVSSV4BaseMetrics          `json:"baseMetrics,omitzero"`
	SupplementalMetrics             *CVSSV4SupplementalMetrics  `json:"supplementalMetrics,omitzero"`
	EnvironmentalMetrics            *CVSSV4EnvironmentalMetrics `json:"environmentalMetrics,omitzero"`
	ThreatMetrics                   *CVSSV4ThreatMetrics        `json:"threatMetrics,omitzero"`
	BaseScore                       *float64                    `json:"baseScore,omitzero"`
	BaseSeverity                    *string                     `json:"baseSeverity,omitzero"`
	BaseEnvironmentalScore          *float64                    `json:"baseEnvironmentalScore,omitzero"`
	BaseEnvironmentalSeverity       *string                     `json:"baseEnvironmentalSeverity,omitzero"`
	BaseThreatScore                 *float64                    `json:"baseThreatScore,omitzero"`
	BaseThreatSeverity              *string                     `json:"baseThreatSeverity,omitzero"`
	BaseThreatEnvironmentalScore    *float64                    `json:"baseThreatEnvironmentalScore,omitzero"`
	BaseThreatEnvironmentalSeverity *string                     `json:"baseThreatEnvironmentalSeverity,omitzero"`
}

// CVSSV4BaseMetrics is also the shape of the modified base metrics in
// CVSSV4EnvironmentalMetrics.
type CVSSV4BaseMetrics struct {
	ExploitabilityMetrics         *CVSSV4ExploitabilityMetrics `json:"exploitabilityMetrics,omitzero"`
	VulnerableSystemImpactMetrics *CVSSV4SystemImpactMetrics   `json:"vulnerableSystemImpactMetrics,omitzero"`
	SubsequentSystemImpactMetrics *CVSSV4SystemImpactMetrics   `json:"subsequentSystemImpactMetrics,omitzero"`
}

type CVSSV4ExploitabilityMetrics struct {
	AttackVector       *string `json:"attackVector,omitzero"`
	AttackComplexity   *string `json:"attackComplexity,omitzero"`
	AttackRequirements *string `json:"attackRequirements,omitzero"`
	PrivilegesRequired *string `json:"privilegesRequired,omitzero"`
	UserInteraction    *string `json:"userInteraction,omitzero"`
}

type CVSSV4SystemImpactMetrics struct {
	ConfidentialityImpact *string `json:"confidentialityImpact,omitzero"`
	IntegrityImpact       *string `json:"integrityImpact,omitzero"`
	AvailabilityImpact    *string `json:"availabilityImpact,omitzero"`
}

type CVSSV4SupplementalMetrics struct {
	Safety                      *string `json:"safety,omitzero"`
	Automatable                 *string `json:"automatable,omitzero"`
	Recovery                    *string `json:"recovery,omitzero"`
	ValueDensity                *string `json:"valueDensity,omitzero"`
	VulnerabilityResponseEffort *string `json:"vulnerabilityResponseEffort,omitzero"`
	ProviderUrgency             *string `json:"providerUrgency,omitzero"`
}

type CVSSV4EnvironmentalMetrics struct {
	ModifiedBaseMetrics  *CVSSV4BaseMetrics          `json:"modifiedBaseMetrics,omitzero"`
	SecurityRequirements *CVSSV4SecurityRequirements `json:"securityRequirements,omitzero"`
}

type CVSSV4SecurityRequirements struct {
	ConfidentialityRequirements *string `json:"confidentialityRequirements,omitzero"`
	IntegrityRequirements       *string `json:"integrityRequirements,omitzero"`
	AvailabilityRequirements    *string `json:"availabilityRequirements,omitzero"`
}

type CVSSV4ThreatMetrics struct {
	ExploitMaturity *string `json:"exploitMaturity,omitzero"`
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
	ID              string                      `json:"id"`
	Title           *string                     `json:"title,omitzero"`
	Summary         *string                     `json:"summary,omitzero"`
	Instructions    *string                     `json:"instructions,omitzero"`
	References      []string                    `json:"references,omitzero"`
	Published       *string                     `json:"published,omitzero"`
	Description     *string                     `json:"description,omitzero"`
	IsHidden        *bool                       `json:"is_hidden,omitzero"`
	ReleasePackages map[string][]ReleasePackage `json:"release_packages,omitzero"`
	Type            *string                     `json:"type,omitzero"`
	CVEsIDs         []string                    `json:"cves_ids,omitzero"`
}

type ReleasePackage struct {
	Name        string  `json:"name"`
	Version     string  `json:"version"`
	Description *string `json:"description,omitzero"`
	IsSource    bool    `json:"is_source"`
	IsVisible   *bool   `json:"is_visible,omitzero"`
	SourceLink  *string `json:"source_link,omitzero"`
	VersionLink *string `json:"version_link,omitzero"`
	Pocket      *string `json:"pocket,omitzero"`
	PackageType *string `json:"package_type,omitzero"`
	Channel     *string `json:"channel,omitzero"`
}
