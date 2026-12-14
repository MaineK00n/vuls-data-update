package cve

// Top level structure for CVE JSON API 2.0 data
// https://csrc.nist.gov/schema/nvd/api/2.0/cve_api_json_2.0.schema
type api20 struct {
	ResultsPerPage  int    `json:"resultsPerPage"`
	StartIndex      int    `json:"startIndex"`
	TotalResults    int    `json:"totalResults"`
	Format          string `json:"format"`
	Version         string `json:"version"`
	Timestamp       string `json:"timestamp"`
	Vulnerabilities []struct {
		CVE CVE `json:"cve"`
	} `json:"vulnerabilities"`
}

// Top level structure that fetch command stores CVE json files
type CVE struct {
	ID                    string          `json:"id"`
	SourceIdentifier      string          `json:"sourceIdentifier,omitempty"`
	VulnStatus            string          `json:"vulnStatus,omitempty"`
	Published             string          `json:"published"`
	LastModified          string          `json:"lastModified"`
	EvaluatorComment      string          `json:"evaluatorComment,omitempty"`
	EvaluatorSolution     string          `json:"evaluatorSolution,omitempty"`
	EvaluatorImpact       string          `json:"evaluatorImpact,omitempty"`
	CISAExploitAdd        string          `json:"cisaExploitAdd,omitempty"`
	CISAActionDue         string          `json:"cisaActionDue,omitempty"`
	CISARequiredAction    string          `json:"cisaRequiredAction,omitempty"`
	CISAVulnerabilityName string          `json:"cisaVulnerabilityName,omitempty"`
	CVETags               []CVETags       `json:"cveTags,omitempty"`
	Descriptions          []LangString    `json:"descriptions"`
	References            []Reference     `json:"references"`
	Metrics               Metrics         `json:"metrics,omitzero"`
	Affected              []Affected      `json:"affected,omitempty"`
	Weaknesses            []Weakness      `json:"weaknesses,omitempty"`
	Configurations        []Config        `json:"configurations,omitempty"`
	VendorComments        []VendorComment `json:"vendorComments,omitempty"`
}

type CVETags struct {
	SourceIdentifier string   `json:"sourceIdentifier,omitempty"`
	Tags             []string `json:"tags,omitempty"` // enum: unsupported-when-assigned, exclusively-hosted-service, disputed
}

type LangString struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type Reference struct {
	Source string   `json:"source,omitempty"`
	Tags   []string `json:"tags,omitempty"`
	URL    string   `json:"url"`
}

// Metric scores for a vulnerability as found on NVD.
type Metrics struct {
	// CVSS V2.0 score.
	CVSSMetricV2 []CVSSMetricV2 `json:"cvssMetricV2,omitempty"`
	// CVSS V3.0 score.
	CVSSMetricV30 []CVSSMetricV30 `json:"cvssMetricV30,omitempty"`
	// CVSS V3.1 score.
	CVSSMetricV31 []CVSSMetricV31 `json:"cvssMetricV31,omitempty"`
	// CVSS V4.0 score.
	CVSSMetricV40 []CVSSMetricV40 `json:"cvssMetricV40,omitempty"`
	// SSVC V2.0.3 score.
	SSVCV203 []SSVCV203 `json:"ssvcV203,omitempty"`
}

type CVSSMetricV2 struct {
	Source                  string  `json:"source"`
	Type                    string  `json:"type"`
	CvssData                CVSSV20 `json:"cvssData"`
	BaseSeverity            string  `json:"baseSeverity,omitempty"`
	ExploitabilityScore     float64 `json:"exploitabilityScore,omitempty"`
	ImpactScore             float64 `json:"impactScore,omitempty"`
	ACInsufInfo             bool    `json:"acInsufInfo,omitempty"`
	ObtainAllPrivilege      bool    `json:"obtainAllPrivilege,omitempty"`
	ObtainUserPrivilege     bool    `json:"obtainUserPrivilege,omitempty"`
	ObtainOtherPrivilege    bool    `json:"obtainOtherPrivilege,omitempty"`
	UserInteractionRequired bool    `json:"userInteractionRequired,omitempty"`
}

type Config struct {
	Operator string `json:"operator,omitempty"`
	Negate   bool   `json:"negate,omitempty"`
	Nodes    []Node `json:"nodes"`
}

// Defines a configuration node in an NVD applicability statement.
type Node struct {
	Operator string     `json:"operator"`
	Negate   bool       `json:"negate,omitempty"`
	CPEMatch []CPEMatch `json:"cpeMatch"`
}

// CPE match string or range
type CPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	MatchCriteriaID       string `json:"matchCriteriaId"`
	VersionStartExcluding string `json:"versionStartExcluding,omitempty"`
	VersionStartIncluding string `json:"versionStartIncluding,omitempty"`
	VersionEndExcluding   string `json:"versionEndExcluding,omitempty"`
	VersionEndIncluding   string `json:"versionEndIncluding,omitempty"`
}

type CVSSMetricV30 struct {
	Source              string  `json:"source"`
	Type                string  `json:"type"`
	CVSSData            CVSSV30 `json:"cvssData"`
	ExploitabilityScore float64 `json:"exploitabilityScore,omitempty"`
	ImpactScore         float64 `json:"impactScore,omitempty"`
}

type CVSSMetricV31 struct {
	Source              string   `json:"source"`
	Type                string   `json:"type"`
	CVSSData            CVSSV31  `json:"cvssData"`
	ExploitabilityScore *float64 `json:"exploitabilityScore,omitempty"`
	ImpactScore         *float64 `json:"impactScore,omitempty"`
}

type CVSSMetricV40 struct {
	Source   string  `json:"source"`
	Type     string  `json:"type"`
	CVSSData CVSSV40 `json:"cvssData"`
}

type SSVCV203 struct {
	Source   string `json:"source"`
	SSVCData SSVC   `json:"ssvcData"`
}

// Computed SSVC score representing the path in the decision tree
// https://csrc.nist.gov/schema/nvd/api/2.0/ssvc-v2.0.3.json
type SSVC struct {
	Computed        string           `json:"computed,omitempty"`
	Options         []map[string]any `json:"options"`
	Timestamp       string           `json:"timestamp,omitempty"`
	Role            string           `json:"role"`
	Version         string           `json:"version"`
	DecisionTree    any              `json:"decisionTree,omitempty"`
	ID              string           `json:"id,omitempty"`
	DecisionTreeURL string           `json:"decisionTreeUrl,omitempty"`
	Schema          string           `json:"$schema,omitempty"`
	Generator       string           `json:"generator,omitempty"`
}

type Affected struct {
	Source       string         `json:"source"`
	AffectedData []AffectedData `json:"affectedData"`
}

// Product information representing the products vulnerable to the CVE
// https://csrc.nist.gov/schema/nvd/api/2.0/cve_affected_1.0.json
type AffectedData struct {
	Vendor          string                   `json:"vendor,omitempty"`
	Product         string                   `json:"product,omitempty"`
	CollectionURL   string                   `json:"collectionURL,omitempty"`
	PackageName     string                   `json:"packageName,omitempty"`
	CPEs            []string                 `json:"cpes,omitempty"`
	Modules         []string                 `json:"modules,omitempty"`
	ProgramFiles    []string                 `json:"programFiles,omitempty"`
	ProgramRoutines []AffectedProgramRoutine `json:"programRoutines,omitempty"`
	Platforms       []string                 `json:"platforms,omitempty"`
	Repo            string                   `json:"repo,omitempty"`
	DefaultStatus   string                   `json:"defaultStatus,omitempty"` // enum: affected, unaffected, unknown
	Versions        []AffectedVersion        `json:"versions,omitempty"`
	PackageURL      string                   `json:"packageURL,omitempty"`
}

type AffectedProgramRoutine struct {
	Name string `json:"name"`
}

type AffectedVersion struct {
	Version         string                  `json:"version"`
	Status          string                  `json:"status"` // enum: affected, unaffected, unknown
	VersionType     string                  `json:"versionType,omitempty"`
	LessThan        string                  `json:"lessThan,omitempty"`
	LessThanOrEqual string                  `json:"lessThanOrEqual,omitempty"`
	Changes         []AffectedVersionChange `json:"changes,omitempty"`
}

type AffectedVersionChange struct {
	At     string `json:"at"`
	Status string `json:"status"` // enum: affected, unaffected, unknown
}

type VendorComment struct {
	Organization string `json:"organization"`
	Comment      string `json:"comment"`
	LastModified string `json:"lastModified"`
}

type Weakness struct {
	Source      string       `json:"source"`
	Type        string       `json:"type"`
	Description []LangString `json:"description"`
}

// https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v4.0.json
type CVSSV40 struct {
	// CVSS Version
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
	ProviderUrgency                   *string  `json:"providerUrgency,omitempty"`
	Recovery                          *string  `json:"Recovery,omitempty"`
	ValueDensity                      *string  `json:"valueDensity,omitempty"`
	VulnerabilityResponseEffort       *string  `json:"vulnerabilityResponseEffort,omitempty"`
	ThreatScore                       *float64 `json:"threatScore,omitempty"`
	ThreatSeverity                    *string  `json:"threatSeverity,omitempty"`
	EnvironmentalScore                *float64 `json:"environmentalScore,omitempty"`
	EnvironmentalSeverity             *string  `json:"environmentalSeverity,omitempty"`

	// NVD: the names NVD gave the metrics above in 2024, as the responses in
	// testdata/fixtures show. NVD now writes the names of the schema, but a
	// response that still carries these is kept whole.
	VulnerableSystemConfidentiality         *string `json:"vulnerableSystemConfidentiality,omitempty"`
	VulnerableSystemIntegrity               *string `json:"vulnerableSystemIntegrity,omitempty"`
	VulnerableSystemAvailability            *string `json:"vulnerableSystemAvailability,omitempty"`
	SubsequentSystemConfidentiality         *string `json:"subsequentSystemConfidentiality,omitempty"`
	SubsequentSystemIntegrity               *string `json:"subsequentSystemIntegrity,omitempty"`
	SubsequentSystemAvailability            *string `json:"subsequentSystemAvailability,omitempty"`
	ConfidentialityRequirements             *string `json:"confidentialityRequirements,omitempty"`
	IntegrityRequirements                   *string `json:"integrityRequirements,omitempty"`
	AvailabilityRequirements                *string `json:"availabilityRequirements,omitempty"`
	ModifiedVulnerableSystemConfidentiality *string `json:"modifiedVulnerableSystemConfidentiality,omitempty"`
	ModifiedVulnerableSystemIntegrity       *string `json:"modifiedVulnerableSystemIntegrity,omitempty"`
	ModifiedVulnerableSystemAvailability    *string `json:"modifiedVulnerableSystemAvailability,omitempty"`
	ModifiedSubsequentSystemConfidentiality *string `json:"modifiedSubsequentSystemConfidentiality,omitempty"`
	ModifiedSubsequentSystemIntegrity       *string `json:"modifiedSubsequentSystemIntegrity,omitempty"`
	ModifiedSubsequentSystemAvailability    *string `json:"modifiedSubsequentSystemAvailability,omitempty"`
	LowercaseSafety                         *string `json:"safety,omitempty"`
	LowercaseAutomatable                    *string `json:"automatable,omitempty"`
	LowercaseRecovery                       *string `json:"recovery,omitempty"`
}

// https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v3.1.json
type CVSSV31 struct {
	// CVSS Version
	Version                       string  `json:"version"`
	VectorString                  string  `json:"vectorString"`
	AttackVector                  string  `json:"attackVector,omitempty"`
	AttackComplexity              string  `json:"attackComplexity,omitempty"`
	PrivilegesRequired            string  `json:"privilegesRequired,omitempty"`
	UserInteraction               string  `json:"userInteraction,omitempty"`
	Scope                         string  `json:"scope,omitempty"`
	ConfidentialityImpact         string  `json:"confidentialityImpact,omitempty"`
	IntegrityImpact               string  `json:"integrityImpact,omitempty"`
	AvailabilityImpact            string  `json:"availabilityImpact,omitempty"`
	BaseScore                     float64 `json:"baseScore"`
	BaseSeverity                  string  `json:"baseSeverity"`
	ExploitCodeMaturity           string  `json:"exploitCodeMaturity,omitempty"`
	RemediationLevel              string  `json:"remediationLevel,omitempty"`
	ReportConfidence              string  `json:"reportConfidence,omitempty"`
	TemporalScore                 float64 `json:"temporalScore,omitempty"`
	TemporalSeverity              string  `json:"temporalSeverity,omitempty"`
	ConfidentialityRequirement    string  `json:"confidentialityRequirement,omitempty"`
	IntegrityRequirement          string  `json:"integrityRequirement,omitempty"`
	AvailabilityRequirement       string  `json:"availabilityRequirement,omitempty"`
	ModifiedAttackVector          string  `json:"modifiedAttackVector,omitempty"`
	ModifiedAttackComplexity      string  `json:"modifiedAttackComplexity,omitempty"`
	ModifiedPrivilegesRequired    string  `json:"modifiedPrivilegesRequired,omitempty"`
	ModifiedUserInteraction       string  `json:"modifiedUserInteraction,omitempty"`
	ModifiedScope                 string  `json:"modifiedScope,omitempty"`
	ModifiedConfidentialityImpact string  `json:"modifiedConfidentialityImpact,omitempty"`
	ModifiedIntegrityImpact       string  `json:"modifiedIntegrityImpact,omitempty"`
	ModifiedAvailabilityImpact    string  `json:"modifiedAvailabilityImpact,omitempty"`
	EnvironmentalScore            float64 `json:"environmentalScore,omitempty"`
	EnvironmentalSeverity         string  `json:"environmentalSeverity,omitempty"`
}

// https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v3.0.json
type CVSSV30 struct {
	// CVSS Version
	Version                       string   `json:"version"`
	VectorString                  string   `json:"vectorString"`
	AttackVector                  string   `json:"attackVector,omitempty"`
	AttackComplexity              string   `json:"attackComplexity,omitempty"`
	PrivilegesRequired            string   `json:"privilegesRequired,omitempty"`
	UserInteraction               string   `json:"userInteraction,omitempty"`
	Scope                         string   `json:"scope,omitempty"`
	ConfidentialityImpact         string   `json:"confidentialityImpact,omitempty"`
	IntegrityImpact               string   `json:"integrityImpact,omitempty"`
	AvailabilityImpact            string   `json:"availabilityImpact,omitempty"`
	BaseScore                     float64  `json:"baseScore"`
	BaseSeverity                  string   `json:"baseSeverity"`
	ExploitCodeMaturity           string   `json:"exploitCodeMaturity,omitempty"`
	RemediationLevel              string   `json:"remediationLevel,omitempty"`
	ReportConfidence              string   `json:"reportConfidence,omitempty"`
	TemporalScore                 *float64 `json:"temporalScore,omitempty"`
	TemporalSeverity              string   `json:"temporalSeverity,omitempty"`
	ConfidentialityRequirement    string   `json:"confidentialityRequirement,omitempty"`
	IntegrityRequirement          string   `json:"integrityRequirement,omitempty"`
	AvailabilityRequirement       string   `json:"availabilityRequirement,omitempty"`
	ModifiedAttackVector          string   `json:"modifiedAttackVector,omitempty"`
	ModifiedAttackComplexity      string   `json:"modifiedAttackComplexity,omitempty"`
	ModifiedPrivilegesRequired    string   `json:"modifiedPrivilegesRequired,omitempty"`
	ModifiedUserInteraction       string   `json:"modifiedUserInteraction,omitempty"`
	ModifiedScope                 string   `json:"modifiedScope,omitempty"`
	ModifiedConfidentialityImpact string   `json:"modifiedConfidentialityImpact,omitempty"`
	ModifiedIntegrityImpact       string   `json:"modifiedIntegrityImpact,omitempty"`
	ModifiedAvailabilityImpact    string   `json:"modifiedAvailabilityImpact,omitempty"`
	EnvironmentalScore            *float64 `json:"environmentalScore,omitempty"`
	EnvironmentalSeverity         string   `json:"environmentalSeverity,omitempty"`
}

// https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v2.0.json
type CVSSV20 struct {
	// CVSS Version
	Version                    string  `json:"version"`
	VectorString               string  `json:"vectorString"`
	AccessVector               string  `json:"accessVector,omitempty"`
	AccessComplexity           string  `json:"accessComplexity,omitempty"`
	Authentication             string  `json:"authentication,omitempty"`
	ConfidentialityImpact      string  `json:"confidentialityImpact,omitempty"`
	IntegrityImpact            string  `json:"integrityImpact,omitempty"`
	AvailabilityImpact         string  `json:"availabilityImpact,omitempty"`
	BaseScore                  float64 `json:"baseScore"`
	Exploitability             string  `json:"exploitability,omitempty"`
	RemediationLevel           string  `json:"remediationLevel,omitempty"`
	ReportConfidence           string  `json:"reportConfidence,omitempty"`
	TemporalScore              float64 `json:"temporalScore,omitempty"`
	CollateralDamagePotential  string  `json:"collateralDamagePotential,omitempty"`
	TargetDistribution         string  `json:"targetDistribution,omitempty"`
	ConfidentialityRequirement string  `json:"confidentialityRequirement,omitempty"`
	IntegrityRequirement       string  `json:"integrityRequirement,omitempty"`
	AvailabilityRequirement    string  `json:"availabilityRequirement,omitempty"`
	EnvironmentalScore         float64 `json:"environmentalScore,omitempty"`
}
