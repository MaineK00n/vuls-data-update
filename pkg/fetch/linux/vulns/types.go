package vulns

import "encoding/json/jsontext"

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

// Record is a CVE JSON 5 record as the kernel CNA writes it, which has a CNA
// container only.
type Record struct {
	DataType    string      `json:"dataType"`
	DataVersion string      `json:"dataVersion"`
	CVEMetadata CVEMetadata `json:"cveMetadata"`
	Containers  struct {
		CNA CNA `json:"cna"`
	} `json:"containers"`
}

type CVEMetadata struct {
	// CVEID is matched case-insensitively because the CVE JSON 5.0 records of
	// some CVEs rejected in 2024 spell the member "cveID".
	CVEID             string  `json:"cveId,case:ignore"`
	AssignerOrgID     string  `json:"assignerOrgId"`
	AssignerShortName *string `json:"assignerShortName,omitempty"`
	RequesterUserID   *string `json:"requesterUserId,omitempty"`

	// Serial is kept as it is written: a number, except in the CVE JSON 5.0
	// records, where it is a string.
	Serial jsontext.Value `json:"serial,omitempty"`

	State         string  `json:"state"`
	DatePublished *string `json:"datePublished,omitempty"`
	DateUpdated   *string `json:"dateUpdated,omitempty"`
	DateReserved  *string `json:"dateReserved,omitempty"`
	DateRejected  *string `json:"dateRejected,omitempty"`
}

type CNA struct {
	ProviderMetadata ProviderMetadata   `json:"providerMetadata"`
	DateAssigned     *string            `json:"dateAssigned,omitempty"`
	DatePublic       *string            `json:"datePublic,omitempty"`
	Title            *string            `json:"title,omitempty"`
	Descriptions     []Description      `json:"descriptions,omitempty"`
	Affected         []Product          `json:"affected,omitempty"`
	CPEApplicability []CPEApplicability `json:"cpeApplicability,omitempty"`
	ProblemTypes     []ProblemType      `json:"problemTypes,omitempty"`
	Impacts          []Impact           `json:"impacts,omitempty"`
	Metrics          []Metric           `json:"metrics,omitempty"`
	Configurations   []Description      `json:"configurations,omitempty"`
	Workarounds      []Description      `json:"workarounds,omitempty"`
	Solutions        []Description      `json:"solutions,omitempty"`
	Exploits         []Description      `json:"exploits,omitempty"`
	References       []Reference        `json:"references,omitempty"`
	Timeline         Timeline           `json:"timeline,omitempty"`
	Credits          Credits            `json:"credits,omitempty"`
	Source           any                `json:"source,omitempty"`
	Tags             []string           `json:"tags,omitempty"`
	TaxonomyMappings TaxonomyMappings   `json:"taxonomyMappings,omitempty"`
	RejectedReasons  []Description      `json:"rejectedReasons,omitempty"`
	ReplacedBy       []string           `json:"replacedBy,omitempty"`
	XGenerator       jsontext.Value     `json:"x_generator,omitempty"`
}

type ProviderMetadata struct {
	OrgID       string  `json:"orgId"`
	ShortName   *string `json:"shortName,omitempty"`
	DateUpdated *string `json:"dateUpdated,omitempty"`
}

type Description struct {
	Lang            string `json:"lang"`
	Value           string `json:"value"`
	SupportingMedia []struct {
		Type   string `json:"type"`
		Base64 *bool  `json:"base64,omitempty"`
		Value  string `json:"value"`
	} `json:"supportingMedia,omitempty"`
}

type Product struct {
	Vendor        *string  `json:"vendor,omitempty"`
	Product       *string  `json:"product,omitempty"`
	CollectionURL *string  `json:"collectionURL,omitempty"`
	PackageName   *string  `json:"packageName,omitempty"`
	CPEs          []string `json:"cpes,omitempty"`
	Modules       []string `json:"modules,omitempty"`

	// ProgramFiles names the files the fixing commits change, relative to the
	// top of the kernel tree.
	ProgramFiles    []string `json:"programFiles,omitempty"`
	ProgramRoutines []struct {
		Name string `json:"name"`
	} `json:"programRoutines,omitempty"`

	Platforms     []string  `json:"platforms,omitempty"`
	Repo          *string   `json:"repo,omitempty"`
	DefaultStatus *string   `json:"defaultStatus,omitempty"`
	Versions      []Version `json:"versions,omitempty"`
}

type Version struct {
	Version         string  `json:"version"`
	Status          string  `json:"status"`
	VersionType     *string `json:"versionType,omitempty"`
	LessThan        *string `json:"lessThan,omitempty"`
	LessThanOrEqual *string `json:"lessThanOrEqual,omitempty"`
	Changes         []struct {
		At     string `json:"at"`
		Status string `json:"status"`
	} `json:"changes,omitempty"`
}

type CPEApplicability struct {
	Operator *string `json:"operator,omitempty"`
	Negate   *bool   `json:"negate,omitempty"`
	Nodes    []Node  `json:"nodes"`
}

type Node struct {
	Operator string     `json:"operator"`
	Negate   *bool      `json:"negate,omitempty"`
	CPEMatch []CPEMatch `json:"cpeMatch"`
}

type CPEMatch struct {
	Vulnerable            bool    `json:"vulnerable"`
	Criteria              string  `json:"criteria"`
	MatchCriteriaID       *string `json:"matchCriteriaId,omitempty"`
	VersionStartExcluding *string `json:"versionStartExcluding,omitempty"`
	VersionStartIncluding *string `json:"versionStartIncluding,omitempty"`
	VersionEndExcluding   *string `json:"versionEndExcluding,omitempty"`
	VersionEndIncluding   *string `json:"versionEndIncluding,omitempty"`
}

type ProblemType struct {
	Descriptions []struct {
		Type        *string     `json:"type,omitempty"`
		Lang        string      `json:"lang"`
		Description string      `json:"description"`
		CweID       *string     `json:"cweId,omitempty"`
		References  []Reference `json:"references,omitempty"`
	} `json:"descriptions"`
}

type Impact struct {
	Descriptions []Description `json:"descriptions"`
	CapecID      *string       `json:"capecId,omitempty"`
}

type Metric struct {
	Format    *string `json:"format,omitempty"`
	Scenarios []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"scenarios,omitempty"`
	CVSSv2  *CVSSv2  `json:"cvssV2_0,omitempty"`
	CVSSv30 *CVSSv30 `json:"cvssV3_0,omitempty"`
	CVSSv31 *CVSSv31 `json:"cvssV3_1,omitempty"`
	CVSSv40 *CVSSv40 `json:"cvssV4_0,omitempty"`
	Other   *struct {
		Type    string         `json:"type"`
		Content jsontext.Value `json:"content"`
	} `json:"other,omitempty"`
}

type CVSSv2 struct {
	Version                    string   `json:"version"`
	VectorString               string   `json:"vectorString"`
	AccessVector               *string  `json:"accessVector,omitempty"`
	AccessComplexity           *string  `json:"accessComplexity,omitempty"`
	Authentication             *string  `json:"authentication,omitempty"`
	ConfidentialityImpact      *string  `json:"confidentialityImpact,omitempty"`
	IntegrityImpact            *string  `json:"integrityImpact,omitempty"`
	AvailabilityImpact         *string  `json:"availabilityImpact,omitempty"`
	BaseScore                  float64  `json:"baseScore"`
	Exploitability             *string  `json:"exploitability,omitempty"`
	RemediationLevel           *string  `json:"remediationLevel,omitempty"`
	ReportConfidence           *string  `json:"reportConfidence,omitempty"`
	TemporalScore              *float64 `json:"temporalScore,omitempty"`
	CollateralDamagePotential  *string  `json:"collateralDamagePotential,omitempty"`
	TargetDistribution         *string  `json:"targetDistribution,omitempty"`
	ConfidentialityRequirement *string  `json:"confidentialityRequirement,omitempty"`
	IntegrityRequirement       *string  `json:"integrityRequirement,omitempty"`
	AvailabilityRequirement    *string  `json:"availabilityRequirement,omitempty"`
	EnvironmentalScore         *float64 `json:"environmentalScore,omitempty"`
}

type CVSSv30 struct {
	Version                       string   `json:"version"`
	VectorString                  string   `json:"vectorString"`
	AttackVector                  *string  `json:"attackVector,omitempty"`
	AttackComplexity              *string  `json:"attackComplexity,omitempty"`
	PrivilegesRequired            *string  `json:"privilegesRequired,omitempty"`
	UserInteraction               *string  `json:"userInteraction,omitempty"`
	Scope                         *string  `json:"scope,omitempty"`
	ConfidentialityImpact         *string  `json:"confidentialityImpact,omitempty"`
	IntegrityImpact               *string  `json:"integrityImpact,omitempty"`
	AvailabilityImpact            *string  `json:"availabilityImpact,omitempty"`
	BaseScore                     float64  `json:"baseScore"`
	BaseSeverity                  string   `json:"baseSeverity"`
	ExploitCodeMaturity           *string  `json:"exploitCodeMaturity,omitempty"`
	RemediationLevel              *string  `json:"remediationLevel,omitempty"`
	ReportConfidence              *string  `json:"reportConfidence,omitempty"`
	TemporalScore                 *float64 `json:"temporalScore,omitempty"`
	TemporalSeverity              *string  `json:"temporalSeverity,omitempty"`
	ConfidentialityRequirement    *string  `json:"confidentialityRequirement,omitempty"`
	IntegrityRequirement          *string  `json:"integrityRequirement,omitempty"`
	AvailabilityRequirement       *string  `json:"availabilityRequirement,omitempty"`
	ModifiedAttackVector          *string  `json:"modifiedAttackVector,omitempty"`
	ModifiedAttackComplexity      *string  `json:"modifiedAttackComplexity,omitempty"`
	ModifiedPrivilegesRequired    *string  `json:"modifiedPrivilegesRequired,omitempty"`
	ModifiedUserInteraction       *string  `json:"modifiedUserInteraction,omitempty"`
	ModifiedScope                 *string  `json:"modifiedScope,omitempty"`
	ModifiedConfidentialityImpact *string  `json:"modifiedConfidentialityImpact,omitempty"`
	ModifiedIntegrityImpact       *string  `json:"modifiedIntegrityImpact,omitempty"`
	ModifiedAvailabilityImpact    *string  `json:"modifiedAvailabilityImpact,omitempty"`
	EnvironmentalScore            *float64 `json:"environmentalScore,omitempty"`
	EnvironmentalSeverity         *string  `json:"environmentalSeverity,omitempty"`
}

type CVSSv31 struct {
	Version                       string   `json:"version"`
	VectorString                  string   `json:"vectorString"`
	AttackVector                  *string  `json:"attackVector,omitempty"`
	AttackComplexity              *string  `json:"attackComplexity,omitempty"`
	PrivilegesRequired            *string  `json:"privilegesRequired,omitempty"`
	UserInteraction               *string  `json:"userInteraction,omitempty"`
	Scope                         *string  `json:"scope,omitempty"`
	ConfidentialityImpact         *string  `json:"confidentialityImpact,omitempty"`
	IntegrityImpact               *string  `json:"integrityImpact,omitempty"`
	AvailabilityImpact            *string  `json:"availabilityImpact,omitempty"`
	BaseScore                     float64  `json:"baseScore"`
	BaseSeverity                  string   `json:"baseSeverity"`
	ExploitCodeMaturity           *string  `json:"exploitCodeMaturity,omitempty"`
	RemediationLevel              *string  `json:"remediationLevel,omitempty"`
	ReportConfidence              *string  `json:"reportConfidence,omitempty"`
	TemporalScore                 *float64 `json:"temporalScore,omitempty"`
	TemporalSeverity              *string  `json:"temporalSeverity,omitempty"`
	ConfidentialityRequirement    *string  `json:"confidentialityRequirement,omitempty"`
	IntegrityRequirement          *string  `json:"integrityRequirement,omitempty"`
	AvailabilityRequirement       *string  `json:"availabilityRequirement,omitempty"`
	ModifiedAttackVector          *string  `json:"modifiedAttackVector,omitempty"`
	ModifiedAttackComplexity      *string  `json:"modifiedAttackComplexity,omitempty"`
	ModifiedPrivilegesRequired    *string  `json:"modifiedPrivilegesRequired,omitempty"`
	ModifiedUserInteraction       *string  `json:"modifiedUserInteraction,omitempty"`
	ModifiedScope                 *string  `json:"modifiedScope,omitempty"`
	ModifiedConfidentialityImpact *string  `json:"modifiedConfidentialityImpact,omitempty"`
	ModifiedIntegrityImpact       *string  `json:"modifiedIntegrityImpact,omitempty"`
	ModifiedAvailabilityImpact    *string  `json:"modifiedAvailabilityImpact,omitempty"`
	EnvironmentalScore            *float64 `json:"environmentalScore,omitempty"`
	EnvironmentalSeverity         *string  `json:"environmentalSeverity,omitempty"`
}

type CVSSv40 struct {
	Version                           string   `json:"version"`
	VectorString                      string   `json:"vectorString"`
	BaseScore                         float64  `json:"baseScore"`
	BaseSeverity                      string   `json:"baseSeverity"`
	AttackVector                      *string  `json:"attackVector,omitempty"`
	AttackComplexity                  *string  `json:"attackComplexity,omitempty"`
	AttackRequirements                *string  `json:"attackRequirements,omitempty"`
	PrivilegesRequired                *string  `json:"privilegesRequired,omitempty"`
	UserInteraction                   *string  `json:"userInteraction,omitempty"`
	VulnConfidentialityImpact         *string  `json:"vulnConfidentialityImpact,omitempty"`
	VulnIntegrityImpact               *string  `json:"vulnIntegrityImpact,omitempty"`
	VulnAvailabilityImpact            *string  `json:"vulnAvailabilityImpact,omitempty"`
	SubConfidentialityImpact          *string  `json:"subConfidentialityImpact,omitempty"`
	SubIntegrityImpact                *string  `json:"subIntegrityImpact,omitempty"`
	SubAvailabilityImpact             *string  `json:"subAvailabilityImpact,omitempty"`
	ExploitMaturity                   *string  `json:"exploitMaturity,omitempty"`
	ConfidentialityRequirement        *string  `json:"confidentialityRequirement,omitempty"`
	IntegrityRequirement              *string  `json:"integrityRequirement,omitempty"`
	AvailabilityRequirement           *string  `json:"availabilityRequirement,omitempty"`
	ModifiedAttackVector              *string  `json:"modifiedAttackVector,omitempty"`
	ModifiedAttackComplexity          *string  `json:"modifiedAttackComplexity,omitempty"`
	ModifiedAttackRequirements        *string  `json:"modifiedAttackRequirements,omitempty"`
	ModifiedPrivilegesRequired        *string  `json:"modifiedPrivilegesRequired,omitempty"`
	ModifiedUserInteraction           *string  `json:"modifiedUserInteraction,omitempty"`
	ModifiedVulnConfidentialityImpact *string  `json:"modifiedVulnConfidentialityImpact,omitempty"`
	ModifiedVulnIntegrityImpact       *string  `json:"modifiedVulnIntegrityImpact,omitempty"`
	ModifiedVulnAvailabilityImpact    *string  `json:"modifiedVulnAvailabilityImpact,omitempty"`
	ModifiedSubConfidentialityImpact  *string  `json:"modifiedSubConfidentialityImpact,omitempty"`
	ModifiedSubIntegrityImpact        *string  `json:"modifiedSubIntegrityImpact,omitempty"`
	ModifiedSubAvailabilityImpact     *string  `json:"modifiedSubAvailabilityImpact,omitempty"`
	Safety                            *string  `json:"Safety,omitempty"`
	Automatable                       *string  `json:"Automatable,omitempty"`
	Recovery                          *string  `json:"Recovery,omitempty"`
	ValueDensity                      *string  `json:"valueDensity,omitempty"`
	VulnerabilityResponseEffort       *string  `json:"vulnerabilityResponseEffort,omitempty"`
	ProviderUrgency                   *string  `json:"providerUrgency,omitempty"`
	ThreatScore                       *float64 `json:"threatScore,omitempty"`
	ThreatSeverity                    *string  `json:"threatSeverity,omitempty"`
	EnvironmentalScore                *float64 `json:"environmentalScore,omitempty"`
	EnvironmentalSeverity             *string  `json:"environmentalSeverity,omitempty"`
}

type Reference struct {
	Name *string  `json:"name,omitempty"`
	Tags []string `json:"tags,omitempty"`
	URL  string   `json:"url"`
}

type Timeline []struct {
	Time  string `json:"time"`
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type Credits []struct {
	Type  *string `json:"type,omitempty"`
	Lang  string  `json:"lang"`
	User  *string `json:"user,omitempty"`
	Value string  `json:"value"`
}

type TaxonomyMappings []struct {
	TaxonomyVersion   *string `json:"taxonomyVersion,omitempty"`
	TaxonomyName      string  `json:"taxonomyName"`
	TaxonomyRelations []struct {
		TaxonomyID        string `json:"taxonomyId"`
		RelationshipName  string `json:"relationshipName"`
		RelationshipValue string `json:"relationshipValue"`
	} `json:"taxonomyRelations"`
}
