// Package csaf holds the types of a CSAF (Common Security Advisory Framework)
// document, which the fetchers of the sources that publish CSAF share.
//
// The types follow CSAF 2.0 and CSAF 2.1 together, so that a document of either
// version is read whole. Where 2.1 renamed or reshaped a member (scores became
// metrics, purl became purls, cwe became cwes, ...), both are kept, and a member
// that only one of the versions has says so. The CVSS and SSVC members follow
// the schemas CSAF refers to.
//
// What a source writes against the specification is kept as well, in the
// fields commented with the source's name, so that the raw data holds what
// upstream wrote.
package csaf

import "encoding/json/jsontext"

type CSAF struct {
	Schema          string          `json:"$schema,omitempty"` // CSAF 2.1
	Document        Document        `json:"document"`
	ProductTree     ProductTree     `json:"product_tree,omitzero"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
	XExtensions     []Extension     `json:"x_extensions,omitempty"` // CSAF 2.1
}

type Acknowledgment struct {
	Names        []string `json:"names,omitempty"`
	Organization string   `json:"organization,omitempty"`
	Summary      string   `json:"summary,omitempty"`
	URLs         []string `json:"urls,omitempty"`
}

type Branch struct {
	Branches []Branch         `json:"branches,omitempty"`
	Category string           `json:"category"` // enum: architecture, host_name, language, legacy (CSAF 2.0), patch_level, platform (CSAF 2.1), product_family, product_name, product_version, product_version_range, service_pack, specification, vendor
	Name     string           `json:"name"`
	Product  *FullProductName `json:"product,omitempty"`
}

type FullProductName struct {
	Name                        string    `json:"name"`
	ProductID                   ProductID `json:"product_id"`
	ProductIdentificationHelper *struct {
		CPE    string `json:"cpe,omitempty"`
		Hashes []struct {
			FileHashes []struct {
				Algorithm string `json:"algorithm"`
				Value     string `json:"value"`
			} `json:"file_hashes,omitempty"`
			Filename string `json:"filename"`
		} `json:"hashes,omitempty"`
		ModelNumbers  []string `json:"model_numbers,omitempty"`
		PURL          string   `json:"purl,omitempty"`  // CSAF 2.0; 2.1 replaced it with purls
		PURLs         []string `json:"purls,omitempty"` // CSAF 2.1
		SBOMURLs      []string `json:"sbom_urls,omitempty"`
		SerialNumbers []string `json:"serial_numbers,omitempty"`
		SKUs          []string `json:"skus,omitempty"`
		XGenericURIs  []struct {
			Namespace string `json:"namespace"`
			URI       string `json:"uri"`
		} `json:"x_generic_uris,omitempty"`
	} `json:"product_identification_helper,omitempty"`
	XExtensions []Extension `json:"x_extensions,omitempty"` // CSAF 2.1
}

type Lang string // ^(([A-Za-z]{2,3}(-[A-Za-z]{3}(-[A-Za-z]{3}){0,2})?|[A-Za-z]{4,8})(-[A-Za-z]{4})?(-([A-Za-z]{2}|[0-9]{3}))?(-([A-Za-z0-9]{5,8}|[0-9][A-Za-z0-9]{3}))*(-[A-WY-Za-wy-z0-9](-[A-Za-z0-9]{2,8})+)*(-[Xx](-[A-Za-z0-9]{1,8})+)?|[Xx](-[A-Za-z0-9]{1,8})+|[Ii]-[Dd][Ee][Ff][Aa][Uu][Ll][Tt]|[Ii]-[Mm][Ii][Nn][Gg][Oo])$

type Note struct {
	Audience   string           `json:"audience,omitempty"`
	Category   string           `json:"category"`              // enum: description, details, faq, general, legal_disclaimer, other, summary
	GroupIDs   []ProductGroupID `json:"group_ids,omitempty"`   // CSAF 2.1
	ProductIDs []ProductID      `json:"product_ids,omitempty"` // CSAF 2.1
	Text       string           `json:"text"`
	Title      string           `json:"title,omitempty"`
}

type ProductGroupID string

type ProductID string

type Reference struct {
	Category string `json:"category,omitempty"` // enum: external, self
	Summary  string `json:"summary"`
	URL      string `json:"url"`
}

type Version string // pattern: ^(0|[1-9][0-9]*)$|^((0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)(?:-((?:0|[1-9]\\d*|\\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\\.(?:0|[1-9]\\d*|\\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\\+([0-9a-zA-Z-]+(?:\\.[0-9a-zA-Z-]+)*))?)$

// Contact is how to reach a publisher or a party involved. CSAF 2.1.
type Contact struct {
	Details             string `json:"details,omitempty"`
	Email               string `json:"email,omitempty"`
	PublicOpenPGPKeyURL string `json:"public_openpgp_key_url,omitempty"`
	URL                 string `json:"url,omitempty"`
}

// Extension is an item of x_extensions: content that a schema of its own,
// named by $schema, defines. CSAF 2.1.
type Extension struct {
	Schema   string         `json:"$schema"`
	Category string         `json:"category"`         // enum: essential, significant, supplementary
	Content  jsontext.Value `json:"content,omitzero"` // omitzero, not omitempty: an empty object is content too
	Critical bool           `json:"critical"`
}

type Document struct {
	Acknowledgments   []Acknowledgment `json:"acknowledgments,omitempty"`
	AggregateSeverity *struct {
		Namespace string `json:"namespace,omitempty"`
		Text      string `json:"text"`
	} `json:"aggregate_severity,omitempty"`
	Category     string `json:"category"`     // csaf_base, csaf_security_incident_response, csaf_informational_advisory, csaf_security_advisory, csaf_vex; CSAF 2.1 adds csaf_deprecated_security_advisory, csaf_superseded, csaf_withdrawn
	CSAFVersion  string `json:"csaf_version"` // enum: 2.0, 2.1
	Distribution *struct {
		SharingGroup *struct {
			ID   string `json:"id"`
			Name string `json:"name,omitempty"`
		} `json:"sharing_group,omitempty"` // CSAF 2.1
		Text string `json:"text,omitempty"`
		TLP  *struct {
			Label string `json:"label"` // enum: AMBER, GREEN, RED, WHITE (CSAF 2.0); AMBER, AMBER+STRICT, CLEAR, GREEN, RED (CSAF 2.1)
			URL   string `json:"url,omitempty"`
		} `json:"tlp,omitempty"`
	} `json:"distribution,omitempty"`
	// CSAF 2.1: the parties involved and what they did, which CSAF 2.0 gives
	// for each vulnerability as involvements.
	Involvement *struct {
		Actions []struct {
			ActingEntityRefs    []string         `json:"acting_entity_refs"`
			ActionID            string           `json:"action_id"`
			Category            string           `json:"category"` // enum: assessment, confirmation, coordination, discovery, dispute, embargo, exploitation, fix_deployment, fix_release, notification, observation
			Date                string           `json:"date"`
			DLVulnIDs           []string         `json:"dl_vuln_ids,omitempty"`
			GroupIDs            []ProductGroupID `json:"group_ids,omitempty"`
			ProductIDs          []ProductID      `json:"product_ids,omitempty"`
			ReceivingEntityRefs []string         `json:"receiving_entity_refs,omitempty"`
			ReferencedActionIDs []string         `json:"referenced_action_ids,omitempty"`
			Status              string           `json:"status"` // enum: attempted, completed, deferred, discontinued, in_progress, outstanding, planned
			Summary             string           `json:"summary,omitempty"`
		} `json:"actions"`
		Entities []struct {
			Category string   `json:"category"` // enum: adversary, coordinator, discoverer, multiplier, other, public, reporting_authority, user, vendor
			Contact  *Contact `json:"contact,omitempty"`
			EntityID string   `json:"entity_id"`
			Name     string   `json:"name,omitempty"`
		} `json:"entities"`
		EntityGroups []struct {
			EntityGroupID string   `json:"entity_group_id"`
			EntityIDs     []string `json:"entity_ids"`
			Name          string   `json:"name"`
			Summary       string   `json:"summary,omitempty"`
		} `json:"entity_groups,omitempty"`
	} `json:"involvement,omitempty"`
	Lang              Lang   `json:"lang,omitempty"`
	LicenseExpression string `json:"license_expression,omitempty"` // CSAF 2.1
	Notes             []Note `json:"notes,omitempty"`
	Publisher         struct {
		Category         string   `json:"category"`                  // enum: coordinator, discoverer, multiplier (CSAF 2.1), other, translator, user, vendor
		Contact          *Contact `json:"contact,omitempty"`         // CSAF 2.1
		ContactDetails   string   `json:"contact_details,omitempty"` // CSAF 2.0; 2.1 replaced it with contact
		IssuingAuthority string   `json:"issuing_authority,omitempty"`
		Name             string   `json:"name"`
		Namespace        string   `json:"namespace"`
	} `json:"publisher"`
	References []Reference `json:"references,omitempty"`
	SourceLang Lang        `json:"source_lang,omitempty"`
	Title      string      `json:"title"`
	Tracking   struct {
		Aliases            []string `json:"aliases,omitempty"`
		CurrentReleaseDate string   `json:"current_release_date"`
		Generator          struct {
			Date   string `json:"date,omitempty"`
			Engine struct {
				Name    string `json:"name"`
				Version string `json:"version,omitempty"`
			} `json:"engine"`
		} `json:"generator,omitzero"`
		ID                 string `json:"id"`
		InitialReleaseDate string `json:"initial_release_date"`
		RevisionHistory    []struct {
			Date          string  `json:"date"`
			LegacyVersion string  `json:"legacy_version,omitempty"`
			Number        Version `json:"number"`
			Summary       string  `json:"summary"`
		} `json:"revision_history"`
		Status  string  `json:"status"` // enum: draft, final, interim
		Version Version `json:"version"`
	} `json:"tracking"`
	XExtensions []Extension `json:"x_extensions,omitempty"` // CSAF 2.1
}

type ProductTree struct {
	Branches         []Branch          `json:"branches,omitempty"`
	FullProductNames []FullProductName `json:"full_product_names,omitempty"`
	ProductGroups    []struct {
		GroupID    ProductGroupID `json:"group_id"`
		ProductIDs []ProductID    `json:"product_ids"`
		Summary    string         `json:"summary,omitempty"`
	} `json:"product_groups,omitempty"`
	// CSAF 2.1: products made of others, which CSAF 2.0 gives as
	// relationships.
	ProductPaths []struct {
		BeginningProductReference ProductID       `json:"beginning_product_reference"`
		FullProductName           FullProductName `json:"full_product_name"`
		Subpaths                  []struct {
			Category             string    `json:"category"` // enum: default_component_of, external_component_of, installed_on, installed_with, optional_component_of
			NextProductReference ProductID `json:"next_product_reference"`
		} `json:"subpaths"`
	} `json:"product_paths,omitempty"`
	Relationships []Relationship `json:"relationships,omitempty"` // CSAF 2.0; 2.1 replaced them with product_paths
}

type Relationship struct {
	Category                  string          `json:"category"` // enum: default_component_of, external_component_of, installed_on, installed_with, optional_component_of
	FullProductName           FullProductName `json:"full_product_name"`
	ProductReference          ProductID       `json:"product_reference"`
	RelatesToProductReference ProductID       `json:"relates_to_product_reference"`
}

type Vulnerability struct {
	Acknowledgments []Acknowledgment `json:"acknowledgments,omitempty"`
	CVE             string           `json:"cve,omitempty"`
	CWE             *struct {
		ID   string `json:"id"` // pattern: ^CWE-[1-9]\\d{0,5}$
		Name string `json:"name"`
	} `json:"cwe,omitempty"` // CSAF 2.0; 2.1 replaced it with cwes
	CWEs []struct {
		ID      string `json:"id"` // pattern: ^CWE-[1-9]\\d{0,5}$
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"cwes,omitempty"` // CSAF 2.1
	DisclosureDate              string `json:"disclosure_date,omitempty"` // CSAF 2.1
	DiscoveryDate               string `json:"discovery_date,omitempty"`
	DLVulnID                    string `json:"dl_vuln_id,omitempty"` // CSAF 2.1
	FirstKnownExploitationDates []struct {
		Date             string           `json:"date"`
		ExploitationDate string           `json:"exploitation_date"`
		GroupIDs         []ProductGroupID `json:"group_ids,omitempty"`
		ProductIDs       []ProductID      `json:"product_ids,omitempty"`
	} `json:"first_known_exploitation_dates,omitempty"` // CSAF 2.1
	Flags []struct {
		Date       string           `json:"date,omitempty"`
		GroupIDs   []ProductGroupID `json:"group_ids,omitempty"`
		Label      string           `json:"label"` // enum: component_not_present, inline_mitigations_already_exist, vulnerable_code_cannot_be_controlled_by_adversary, vulnerable_code_not_in_execute_path, vulnerable_code_not_present
		ProductIDs []ProductID      `json:"product_ids,omitempty"`
	} `json:"flags,omitempty"`
	IDs []struct {
		GroupIDs   []ProductGroupID `json:"group_ids,omitempty"`   // CSAF 2.1
		ProductIDs []ProductID      `json:"product_ids,omitempty"` // CSAF 2.1
		SystemName string           `json:"system_name"`
		Text       string           `json:"text"`
	} `json:"ids,omitempty"`
	Involvements []struct {
		Date    string `json:"date,omitempty"`
		Party   string `json:"party"`  // enum: coordinator, discoverer, other, user, vendor
		Status  string `json:"status"` // enum: completed, contact_attempted, disputed, in_progress, not_contacted, open
		Summary string `json:"summary,omitempty"`
	} `json:"involvements,omitempty"` // CSAF 2.0; 2.1 moved them to document.involvement
	// CSAF 2.1: the scores and ratings of the vulnerability, which CSAF 2.0
	// gives as scores.
	Metrics []struct {
		Content struct {
			CvssV2                    *CVSSV2     `json:"cvss_v2,omitempty"`
			CvssV3                    *CVSSV3     `json:"cvss_v3,omitempty"`
			CvssV4                    *CVSSV4     `json:"cvss_v4,omitempty"`
			EPSS                      *EPSS       `json:"epss,omitempty"`
			QualitativeSeverityRating string      `json:"qualitative_severity_rating,omitempty"` // enum: critical, high, low, medium, none
			SSVCV2                    *SSVCV2     `json:"ssvc_v2,omitempty"`
			XExtensions               []Extension `json:"x_extensions,omitempty"`
		} `json:"content"`
		Products []ProductID `json:"products"`
		Source   string      `json:"source,omitempty"`
	} `json:"metrics,omitempty"`
	Notes         []Note `json:"notes,omitempty"`
	ProductStatus struct {
		FirstAffected []ProductID `json:"first_affected,omitempty"`
		FirstFixed    []ProductID `json:"first_fixed,omitempty"`
		Fixed         []ProductID `json:"fixed,omitempty"`
		// SUSE: known_affected with a space for the underscore, in VEX
		// documents generated on 2023-02-15.
		KnownAffectedWithSpace []ProductID `json:"known affected,omitempty"`
		KnownAffected          []ProductID `json:"known_affected,omitempty"`
		KnownNotAffected       []ProductID `json:"known_not_affected,omitempty"`
		LastAffected           []ProductID `json:"last_affected,omitempty"`
		Recommended            []ProductID `json:"recommended,omitempty"`
		UnderInvestigation     []ProductID `json:"under_investigation,omitempty"`
		Unknown                []ProductID `json:"unknown,omitempty"` // CSAF 2.1
	} `json:"product_status,omitzero"`
	References []struct {
		Category string `json:"category,omitempty"`
		Summary  string `json:"summary,omitempty"`
		URL      string `json:"url,omitempty"`
	} `json:"references,omitempty"`
	ReleaseDate  string `json:"release_date,omitempty"` // CSAF 2.0; 2.1 replaced it with disclosure_date
	Remediations []struct {
		Category        string           `json:"category"` // enum: fix_planned (CSAF 2.1), mitigation, no_fix_planned, none_available, optional_patch (CSAF 2.1), vendor_fix, workaround
		Date            string           `json:"date,omitempty"`
		Details         string           `json:"details"`
		Entitlements    []string         `json:"entitlements,omitempty"`
		GroupIDs        []ProductGroupID `json:"group_ids,omitempty"`
		ProductIDs      []ProductID      `json:"product_ids,omitempty"`
		RestartRequired *struct {
			Category string `json:"category"` // enum: connected, dependencies, machine, none, parent, service, system, vulnerable_component, zone
			Details  string `json:"details,omitempty"`
		} `json:"restart_required,omitempty"`
		URL string `json:"url,omitempty"`
	} `json:"remediations,omitempty"`
	Scores []struct {
		CvssV2 *CVSSV2 `json:"cvss_v2,omitempty"`
		CvssV3 *CVSSV3 `json:"cvss_v3,omitempty"`
		// Palo Alto Networks: a CVSS v4.0 score in scores, which CSAF 2.0 does
		// not define and CSAF 2.1 gives in metrics.
		CvssV4   *CVSSV4     `json:"cvss_v4,omitempty"`
		Products []ProductID `json:"products"`
	} `json:"scores,omitempty"` // CSAF 2.0; 2.1 replaced them with metrics
	Threats []struct {
		Category string `json:"category"` // enum: exploit_status, impact, target_set
		Date     string `json:"date,omitempty"`
		// Palo Alto Networks: a description of the threat, beside the details
		// CSAF defines.
		Description string           `json:"description,omitempty"`
		Details     string           `json:"details"`
		GroupIDs    []ProductGroupID `json:"group_ids,omitempty"`
		ProductIDs  []ProductID      `json:"product_ids,omitempty"`
	} `json:"threats,omitempty"`
	Title       string      `json:"title,omitempty"`
	XExtensions []Extension `json:"x_extensions,omitempty"` // CSAF 2.1
}

// CVSSV2 is a CVSS v2.0 score, as https://www.first.org/cvss/cvss-v2.0.json
// defines it.
type CVSSV2 struct {
	AccessComplexity           string   `json:"accessComplexity,omitempty"`
	AccessVector               string   `json:"accessVector,omitempty"`
	Authentication             string   `json:"authentication,omitempty"`
	AvailabilityImpact         string   `json:"availabilityImpact,omitempty"`
	AvailabilityRequirement    string   `json:"availabilityRequirement,omitempty"`
	BaseScore                  float64  `json:"baseScore"`
	CollateralDamagePotential  string   `json:"collateralDamagePotential,omitempty"`
	ConfidentialityImpact      string   `json:"confidentialityImpact,omitempty"`
	ConfidentialityRequirement string   `json:"confidentialityRequirement,omitempty"`
	EnvironmentalScore         *float64 `json:"environmentalScore,omitempty"`
	Exploitability             string   `json:"exploitability,omitempty"`
	IntegrityImpact            string   `json:"integrityImpact,omitempty"`
	IntegrityRequirement       string   `json:"integrityRequirement,omitempty"`
	RemediationLevel           string   `json:"remediationLevel,omitempty"`
	ReportConfidence           string   `json:"reportConfidence,omitempty"`
	TargetDistribution         string   `json:"targetDistribution,omitempty"`
	TemporalScore              *float64 `json:"temporalScore,omitempty"`
	VectorString               string   `json:"vectorString"`
	Version                    string   `json:"version"`
}

// CVSSV3 is a CVSS v3.0 or v3.1 score, as
// https://www.first.org/cvss/cvss-v3.0.json and
// https://www.first.org/cvss/cvss-v3.1.json define it.
type CVSSV3 struct {
	// Palo Alto Networks: CVSS v2.0 metrics in a CVSS v3 score.
	AccessComplexity string `json:"accessComplexity,omitempty"`
	// Palo Alto Networks: see AccessComplexity.
	AccessVector     string `json:"accessVector,omitempty"`
	AttackComplexity string `json:"attackComplexity,omitempty"`
	AttackVector     string `json:"attackVector,omitempty"`
	// Palo Alto Networks: see AccessComplexity.
	Authentication             string   `json:"authentication,omitempty"`
	AvailabilityImpact         string   `json:"availabilityImpact,omitempty"`
	AvailabilityRequirement    string   `json:"availabilityRequirement,omitempty"`
	BaseScore                  float64  `json:"baseScore"`
	BaseSeverity               string   `json:"baseSeverity"`
	ConfidentialityImpact      string   `json:"confidentialityImpact,omitempty"`
	ConfidentialityRequirement string   `json:"confidentialityRequirement,omitempty"`
	EnvironmentalScore         *float64 `json:"environmentalScore,omitempty"`
	EnvironmentalSeverity      string   `json:"environmentalSeverity,omitempty"`
	// Microsoft: environmentalScore, misspelled.
	EnvironmentalsScore           *float64 `json:"environmentalsScore,omitempty"`
	ExploitCodeMaturity           string   `json:"exploitCodeMaturity,omitempty"`
	IntegrityImpact               string   `json:"integrityImpact,omitempty"`
	IntegrityRequirement          string   `json:"integrityRequirement,omitempty"`
	ModifiedAttackComplexity      string   `json:"modifiedAttackComplexity,omitempty"`
	ModifiedAttackVector          string   `json:"modifiedAttackVector,omitempty"`
	ModifiedAvailabilityImpact    string   `json:"modifiedAvailabilityImpact,omitempty"`
	ModifiedConfidentialityImpact string   `json:"modifiedConfidentialityImpact,omitempty"`
	ModifiedIntegrityImpact       string   `json:"modifiedIntegrityImpact,omitempty"`
	ModifiedPrivilegesRequired    string   `json:"modifiedPrivilegesRequired,omitempty"`
	ModifiedScope                 string   `json:"modifiedScope,omitempty"`
	ModifiedUserInteraction       string   `json:"modifiedUserInteraction,omitempty"`
	PrivilegesRequired            string   `json:"privilegesRequired,omitempty"`
	RemediationLevel              string   `json:"remediationLevel,omitempty"`
	ReportConfidence              string   `json:"reportConfidence,omitempty"`
	Scope                         string   `json:"scope,omitempty"`
	TemporalScore                 *float64 `json:"temporalScore,omitempty"`
	TemporalSeverity              string   `json:"temporalSeverity,omitempty"`
	UserInteraction               string   `json:"userInteraction,omitempty"`
	VectorString                  string   `json:"vectorString"`
	Version                       string   `json:"version"`
}

// CVSSV4 is a CVSS v4.0 score, as
// https://csrc.nist.gov/schema/nvd/api/2.0/external/cvss-v4.0.json, the FIRST
// schema NVD publishes, defines it. The copy CSAF 2.1 refers to leaves out the
// threat and environmental scores.
type CVSSV4 struct {
	AttackComplexity                  string   `json:"attackComplexity,omitempty"`
	AttackRequirements                string   `json:"attackRequirements,omitempty"`
	AttackVector                      string   `json:"attackVector,omitempty"`
	Automatable                       string   `json:"Automatable,omitempty"`
	AvailabilityRequirement           string   `json:"availabilityRequirement,omitempty"`
	BaseScore                         float64  `json:"baseScore"`
	BaseSeverity                      string   `json:"baseSeverity"`
	ConfidentialityRequirement        string   `json:"confidentialityRequirement,omitempty"`
	EnvironmentalScore                *float64 `json:"environmentalScore,omitempty"`
	EnvironmentalSeverity             string   `json:"environmentalSeverity,omitempty"`
	ExploitMaturity                   string   `json:"exploitMaturity,omitempty"`
	IntegrityRequirement              string   `json:"integrityRequirement,omitempty"`
	ModifiedAttackComplexity          string   `json:"modifiedAttackComplexity,omitempty"`
	ModifiedAttackRequirements        string   `json:"modifiedAttackRequirements,omitempty"`
	ModifiedAttackVector              string   `json:"modifiedAttackVector,omitempty"`
	ModifiedPrivilegesRequired        string   `json:"modifiedPrivilegesRequired,omitempty"`
	ModifiedSubAvailabilityImpact     string   `json:"modifiedSubAvailabilityImpact,omitempty"`
	ModifiedSubConfidentialityImpact  string   `json:"modifiedSubConfidentialityImpact,omitempty"`
	ModifiedSubIntegrityImpact        string   `json:"modifiedSubIntegrityImpact,omitempty"`
	ModifiedUserInteraction           string   `json:"modifiedUserInteraction,omitempty"`
	ModifiedVulnAvailabilityImpact    string   `json:"modifiedVulnAvailabilityImpact,omitempty"`
	ModifiedVulnConfidentialityImpact string   `json:"modifiedVulnConfidentialityImpact,omitempty"`
	ModifiedVulnIntegrityImpact       string   `json:"modifiedVulnIntegrityImpact,omitempty"`
	PrivilegesRequired                string   `json:"privilegesRequired,omitempty"`
	ProviderUrgency                   string   `json:"providerUrgency,omitempty"`
	Recovery                          string   `json:"Recovery,omitempty"`
	Safety                            string   `json:"Safety,omitempty"`
	SubAvailabilityImpact             string   `json:"subAvailabilityImpact,omitempty"`
	SubConfidentialityImpact          string   `json:"subConfidentialityImpact,omitempty"`
	SubIntegrityImpact                string   `json:"subIntegrityImpact,omitempty"`
	ThreatScore                       *float64 `json:"threatScore,omitempty"`
	ThreatSeverity                    string   `json:"threatSeverity,omitempty"`
	UserInteraction                   string   `json:"userInteraction,omitempty"`
	ValueDensity                      string   `json:"valueDensity,omitempty"`
	VectorString                      string   `json:"vectorString"`
	Version                           string   `json:"version"`
	VulnAvailabilityImpact            string   `json:"vulnAvailabilityImpact,omitempty"`
	VulnConfidentialityImpact         string   `json:"vulnConfidentialityImpact,omitempty"`
	VulnIntegrityImpact               string   `json:"vulnIntegrityImpact,omitempty"`
	VulnerabilityResponseEffort       string   `json:"vulnerabilityResponseEffort,omitempty"`
}

// EPSS is an EPSS score of the vulnerability. CSAF 2.1.
type EPSS struct {
	Percentile  string `json:"percentile"`
	Probability string `json:"probability"`
	Timestamp   string `json:"timestamp"`
}

// SSVCV2 is a selection of SSVC decision point values, as
// https://certcc.github.io/SSVC/data/schema/v2/SelectionList_2_0_0.schema.json
// defines it. CSAF 2.1.
type SSVCV2 struct {
	DecisionPointResources []struct {
		Summary string `json:"summary"`
		URI     string `json:"uri"`
	} `json:"decision_point_resources,omitempty"`
	References []struct {
		Summary string `json:"summary"`
		URI     string `json:"uri"`
	} `json:"references,omitempty"`
	SchemaVersion string `json:"schemaVersion"`
	Selections    []struct {
		Definition string `json:"definition,omitempty"`
		Key        string `json:"key"`
		Name       string `json:"name,omitempty"`
		Namespace  string `json:"namespace"`
		Values     []struct {
			Definition string `json:"definition,omitempty"`
			Key        string `json:"key"`
			Name       string `json:"name,omitempty"`
		} `json:"values"`
		Version string `json:"version"`
	} `json:"selections"`
	TargetIDs []string `json:"target_ids,omitempty"`
	Timestamp string   `json:"timestamp"`
}
