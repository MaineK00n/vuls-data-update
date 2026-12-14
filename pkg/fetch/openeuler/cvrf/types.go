package cvrf

import "encoding/xml"

// CVRF is a document of CVRF 1.1, the version openEuler declares
// (http://www.icasi.org/CVRF/schema/cvrf/1.1), field for field with the
// schema (cvrf.xsd, prod.xsd and vuln.xsd of CVRF 1.1). What openEuler writes
// beyond the schema is kept as well, in the fields marked "openEuler:".
type CVRF struct {
	XMLName           xml.Name        `xml:"cvrfdoc" json:"xml_name,omitzero"`
	DocumentTitle     LocalizedString `xml:"DocumentTitle" json:"document_title"`
	DocumentType      LocalizedString `xml:"DocumentType" json:"document_type"`
	DocumentPublisher struct {
		Type             string           `xml:"Type,attr" json:"type"` // enum: Vendor, Discoverer, Coordinator, User, Other
		VendorID         *string          `xml:"VendorID,attr,omitempty" json:"vendor_id,omitempty"`
		ContactDetails   *LocalizedString `xml:"ContactDetails,omitempty" json:"contact_details,omitempty"`
		IssuingAuthority *LocalizedString `xml:"IssuingAuthority,omitempty" json:"issuing_authority,omitempty"`
	} `xml:"DocumentPublisher" json:"document_publisher,omitzero"`
	DocumentTracking struct {
		Identification struct {
			ID    LocalizedString   `xml:"ID" json:"id"`
			Alias []LocalizedString `xml:"Alias,omitempty" json:"alias,omitempty"`
		} `xml:"Identification" json:"identification"`
		Status          string  `xml:"Status" json:"status"` // enum: Draft, Interim, Final
		Version         Version `xml:"Version" json:"version"`
		RevisionHistory struct {
			Revision []struct {
				Number      Version         `xml:"Number" json:"number"`
				Date        string          `xml:"Date" json:"date"`
				Description LocalizedString `xml:"Description" json:"description"`
			} `xml:"Revision" json:"revision"`
		} `xml:"RevisionHistory" json:"revisionhistory"`
		InitialReleaseDate string `xml:"InitialReleaseDate" json:"initial_release_date"`
		CurrentReleaseDate string `xml:"CurrentReleaseDate" json:"current_release_date"`
		Generator          *struct {
			Engine *LocalizedString `xml:"Engine,omitempty" json:"engine,omitempty"`
			Date   *string          `xml:"Date,omitempty" json:"date,omitempty"`
		} `xml:"Generator,omitempty" json:"generator,omitempty"`
	} `xml:"DocumentTracking" json:"document_tracking"`
	DocumentNotes *struct {
		Note []Note `xml:"Note" json:"note"`
	} `xml:"DocumentNotes,omitempty" json:"document_notes,omitempty"`
	DocumentDistribution *LocalizedString `xml:"DocumentDistribution,omitempty" json:"document_distribution,omitempty"`
	AggregateSeverity    *struct {
		NameSpace *string `xml:"Namespace,attr,omitempty" json:"name_space,omitempty"`
		Lang      *Lang   `xml:"http://www.w3.org/XML/1998/namespace lang,attr,omitempty" json:"lang,omitempty"`
		Text      string  `xml:",chardata" json:"text"`
	} `xml:"AggregateSeverity,omitempty" json:"aggregate_severity,omitempty"`
	DocumentReferences *struct {
		Reference []Reference `xml:"Reference" json:"reference"`
	} `xml:"DocumentReferences,omitempty" json:"document_references,omitempty"`
	Acknowledgments *struct {
		Acknowledgment []Acknowledgment `xml:"Acknowledgment" json:"acknowledgment"`
	} `xml:"Acknowledgments,omitempty" json:"acknowledgments,omitempty"`
	ProductTree *ProductTree `xml:"ProductTree,omitempty" json:"product_tree,omitempty"`
	// openEuler: the products of a hot patch advisory (HotPatchSA), laid out
	// as a ProductTree.
	HotPatchTree    *ProductTree    `xml:"HotPatchTree,omitempty" json:"hot_patch_tree,omitempty"`
	Vulnerabilities []Vulnerability `xml:"Vulnerability,omitempty" json:"vulnerabilities,omitempty"`
}

type Version string // pattern: (0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){0,3}

type Lang string

// LocalizedString is the localizedString and localizedNormalizedString of
// CVRF 1.1: text with an optional xml:lang, which defaults to "en".
type LocalizedString struct {
	Lang *Lang  `xml:"http://www.w3.org/XML/1998/namespace lang,attr,omitempty" json:"lang,omitempty"`
	Text string `xml:",chardata" json:"text"`
}

type Note struct {
	Type     string  `xml:"Type,attr" json:"type"` // enum: General, Details, Description, Summary, FAQ, Legal Disclaimer, Other
	Ordinal  int     `xml:"Ordinal,attr" json:"ordinal"`
	Title    *string `xml:"Title,attr,omitempty" json:"title,omitempty"`
	Audience *string `xml:"Audience,attr,omitempty" json:"audience,omitempty"`
	Lang     *Lang   `xml:"http://www.w3.org/XML/1998/namespace lang,attr,omitempty" json:"lang,omitempty"`
	Text     string  `xml:",chardata" json:"text"`
}

type Reference struct {
	Type string `xml:"Type,attr" json:"type"` // enum: External, Self; openEuler also writes "openEuler CVE" and "Other"
	// CVRF 1.1 gives a Reference one URL. openEuler: a Reference may list
	// several, as the "openEuler CVE" one does with the page of each CVE.
	URL         []string        `xml:"URL" json:"url"`
	Description LocalizedString `xml:"Description" json:"description"`
}

type Acknowledgment struct {
	Name         []LocalizedString `xml:"Name,omitempty" json:"name,omitempty"`
	Organization []LocalizedString `xml:"Organization,omitempty" json:"organization,omitempty"`
	Description  *LocalizedString  `xml:"Description,omitempty" json:"description,omitempty"`
	URL          []string          `xml:"URL,omitempty" json:"url,omitempty"`
}

type ProductTree struct {
	Branch          []Branch          `xml:"Branch,omitempty" json:"branch,omitempty"`
	FullProductName []FullProductName `xml:"FullProductName,omitempty" json:"full_product_name,omitempty"`
	Relationship    []Relationship    `xml:"Relationship,omitempty" json:"relationship,omitempty"`
	ProductGroups   *struct {
		Group []struct {
			GroupID     string           `xml:"GroupID,attr" json:"group_id"`
			Description *LocalizedString `xml:"Description,omitempty" json:"description,omitempty"`
			ProductID   []string         `xml:"ProductID" json:"product_id"`
		} `xml:"Group" json:"group"`
	} `xml:"ProductGroups,omitempty" json:"product_groups,omitempty"`
}

type Branch struct {
	Type string `xml:"Type,attr" json:"type"` // enum: Vendor, Product Family, Product Name, Product Version, Patch Level, Service Pack, Architecture, Language, Legacy, Specification, Host Name, Realm, Resource; openEuler also writes "Package Arch"
	Name string `xml:"Name,attr" json:"name"`
	// CVRF 1.1 gives a Branch either one FullProductName or Branches.
	// openEuler: a "Package Arch" Branch lists every package built for the
	// architecture.
	FullProductName []FullProductName `xml:"FullProductName,omitempty" json:"full_product_name,omitempty"`
	Branch          []*Branch         `xml:"Branch,omitempty" json:"branch,omitempty"`
}

type FullProductName struct {
	ProductID string  `xml:"ProductID,attr" json:"product_id"`
	CPE       *string `xml:"CPE,attr,omitempty" json:"cpe,omitempty"`
	Text      string  `xml:",chardata" json:"text"`
}

type Relationship struct {
	ProductReference          string            `xml:"ProductReference,attr" json:"product_reference"`
	RelationType              string            `xml:"RelationType,attr" json:"relation_type"` // enum: Default Component Of, Optional Component Of, External Component Of, Installed On, Installed With
	RelatesToProductReference string            `xml:"RelatesToProductReference,attr" json:"relates_to_product_reference"`
	FullProductName           []FullProductName `xml:"FullProductName" json:"full_product_name"`
}

type Vulnerability struct {
	Ordinal int              `xml:"Ordinal,attr" json:"ordinal"`
	Title   *LocalizedString `xml:"Title,omitempty" json:"title,omitempty"`
	ID      *struct {
		SystemName string `xml:"SystemName,attr" json:"system_name"`
		Text       string `xml:",chardata" json:"text"`
	} `xml:"ID,omitempty" json:"id,omitempty"`
	Notes *struct {
		Note []Note `xml:"Note" json:"note"`
	} `xml:"Notes,omitempty" json:"notes,omitempty"`
	DiscoveryDate *string `xml:"DiscoveryDate,omitempty" json:"discovery_date,omitempty"`
	ReleaseDate   *string `xml:"ReleaseDate,omitempty" json:"release_date,omitempty"`
	Involvements  *struct {
		Involvement []struct {
			Party       string           `xml:"Party,attr" json:"party"`   // enum: Vendor, Discoverer, Coordinator, User, Other
			Status      string           `xml:"Status,attr" json:"status"` // enum: Open, Disputed, In Progress, Completed, Contact Attempted, Not Contacted
			Description *LocalizedString `xml:"Description,omitempty" json:"description,omitempty"`
		} `xml:"Involvement" json:"involvement"`
	} `xml:"Involvements,omitempty" json:"involvements,omitempty"`
	CVE *string `xml:"CVE,omitempty" json:"cve,omitempty"` // pattern: CVE-[0-9\-]+
	CWE []struct {
		ID   string `xml:"ID,attr" json:"id"` // pattern: CWE-[1-9]\d{0,5}
		Lang *Lang  `xml:"http://www.w3.org/XML/1998/namespace lang,attr,omitempty" json:"lang,omitempty"`
		Text string `xml:",chardata" json:"text"`
	} `xml:"CWE,omitempty" json:"cwe,omitempty"`
	ProductStatuses *struct {
		Status []struct {
			Type      string   `xml:"Type,attr" json:"type"` // enum: First Affected, Known Affected, Known Not Affected, First Fixed, Fixed, Recommended, Last Affected
			ProductID []string `xml:"ProductID" json:"product_id"`
		} `xml:"Status" json:"status"`
	} `xml:"ProductStatuses,omitempty" json:"product_statuses,omitempty"`
	Threats *struct {
		Threat []struct {
			Type        string          `xml:"Type,attr" json:"type"` // enum: Impact, Exploit Status, Target Set
			Date        *string         `xml:"Date,attr,omitempty" json:"date,omitempty"`
			Description LocalizedString `xml:"Description" json:"description"`
			ProductID   []string        `xml:"ProductID,omitempty" json:"product_id,omitempty"`
			GroupID     []string        `xml:"GroupID,omitempty" json:"group_id,omitempty"`
		} `xml:"Threat" json:"threat"`
	} `xml:"Threats,omitempty" json:"threats,omitempty"`
	// openEuler writes CVSS v3 vectors into these sets, which CVRF 1.1 shapes
	// after CVSS v2.
	CVSSScoreSets *struct {
		ScoreSet []struct {
			BaseScore          string   `xml:"BaseScore" json:"base_score"`
			TemporalScore      *string  `xml:"TemporalScore,omitempty" json:"temporal_score,omitempty"`
			EnvironmentalScore *string  `xml:"EnvironmentalScore,omitempty" json:"environmental_score,omitempty"`
			Vector             *string  `xml:"Vector,omitempty" json:"vector,omitempty"`
			ProductID          []string `xml:"ProductID,omitempty" json:"product_id,omitempty"`
		} `xml:"ScoreSet" json:"score_set"`
	} `xml:"CVSSScoreSets,omitempty" json:"cvss_score_sets,omitempty"`
	Remediations *struct {
		Remediation []struct {
			Type        string            `xml:"Type,attr" json:"type"` // enum: Workaround, Mitigation, Vendor Fix, None Available, Will Not Fix
			Date        *string           `xml:"Date,attr,omitempty" json:"date,omitempty"`
			Description LocalizedString   `xml:"Description" json:"description"`
			Entitlement []LocalizedString `xml:"Entitlement,omitempty" json:"entitlement,omitempty"`
			URL         *string           `xml:"URL,omitempty" json:"url,omitempty"`
			ProductID   []string          `xml:"ProductID,omitempty" json:"product_id,omitempty"`
			GroupID     []string          `xml:"GroupID,omitempty" json:"group_id,omitempty"`
			// openEuler: the date of the remediation, in a DATE element
			// rather than the Date attribute.
			DATE *string `xml:"DATE,omitempty" json:"date_element,omitempty"`
		} `xml:"Remediation" json:"remediation"`
	} `xml:"Remediations,omitempty" json:"remediations,omitempty"`
	References *struct {
		Reference []Reference `xml:"Reference" json:"reference"`
	} `xml:"References,omitempty" json:"references,omitempty"`
	Acknowledgments *struct {
		Acknowledgment []Acknowledgment `xml:"Acknowledgment" json:"acknowledgment"`
	} `xml:"Acknowledgments,omitempty" json:"acknowledgments,omitempty"`
}
