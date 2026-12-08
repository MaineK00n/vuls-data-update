// Package cvrf holds the types of a CVRF (Common Vulnerability Reporting
// Framework) document, which the fetchers of the sources that publish CVRF
// share.
//
// The types follow CVRF 1.2, the OASIS CSAF TC's Committee Specification 01
// (http://docs.oasis-open.org/csaf/csaf-cvrf/v1.2/cs01/), field for field with
// its schemas, cvrf.xsd, prod.xsd, vuln.xsd and common.xsd. CVRF 1.1, the ICASI
// version 1.2 followed, differs from it only in the CVSS score sets: 1.1 has a
// ScoreSet shaped after CVSS v2, where 1.2 has ScoreSetV2 and ScoreSetV3. The
// types hold both, so that a document of either version is read whole, and the
// namespace of the root element, kept in XMLName, tells which version the
// document declares.
//
// What a source writes against the specification is kept as well, in the
// fields commented with the source's name, so that the raw data holds what
// upstream wrote.
//
// The JSON names are the XML names in snake case, with the name of an element
// that repeats for the slice that holds it. The text of an element is text,
// and xml:lang is lang.
package cvrf

import "encoding/xml"

// CVRF is a cvrfdoc, the root element of a document.
type CVRF struct {
	// XMLName holds the namespace of the root element, the version of CVRF the
	// document declares: http://docs.oasis-open.org/csaf/ns/csaf-cvrf/v1.2/cvrf
	// for 1.2, http://www.icasi.org/CVRF/schema/cvrf/1.1 for 1.1.
	XMLName              xml.Name           `xml:"cvrfdoc" json:"xml_name,omitzero"`
	DocumentTitle        LocalizedString    `xml:"DocumentTitle" json:"document_title,omitzero"`
	DocumentType         LocalizedString    `xml:"DocumentType" json:"document_type,omitzero"`
	DocumentPublisher    DocumentPublisher  `xml:"DocumentPublisher" json:"document_publisher,omitzero"`
	DocumentTracking     DocumentTracking   `xml:"DocumentTracking" json:"document_tracking,omitzero"`
	DocumentNotes        *Notes             `xml:"DocumentNotes" json:"document_notes,omitempty"`
	DocumentDistribution *LocalizedString   `xml:"DocumentDistribution" json:"document_distribution,omitempty"`
	AggregateSeverity    *AggregateSeverity `xml:"AggregateSeverity" json:"aggregate_severity,omitempty"`
	DocumentReferences   *References        `xml:"DocumentReferences" json:"document_references,omitempty"`
	Acknowledgments      *Acknowledgments   `xml:"Acknowledgments" json:"acknowledgments,omitempty"`
	ProductTree          *ProductTree       `xml:"ProductTree" json:"product_tree,omitempty"`
	Vulnerability        []Vulnerability    `xml:"Vulnerability" json:"vulnerability,omitempty"`
}

// LocalizedString is the localizedString and localizedNormalizedString of
// CVRF: text in the language xml:lang names, English when it names none.
type LocalizedString struct {
	Lang string `xml:"http://www.w3.org/XML/1998/namespace lang,attr" json:"lang,omitempty"`
	Text string `xml:",chardata" json:"text,omitempty"`
}

type DocumentPublisher struct {
	Type             string           `xml:"Type,attr" json:"type,omitempty"` // enum: Vendor, Discoverer, Coordinator, User, Other
	VendorID         string           `xml:"VendorID,attr" json:"vendor_id,omitempty"`
	ContactDetails   *LocalizedString `xml:"ContactDetails" json:"contact_details,omitempty"`
	IssuingAuthority *LocalizedString `xml:"IssuingAuthority" json:"issuing_authority,omitempty"`
}

type DocumentTracking struct {
	Identification struct {
		ID    LocalizedString   `xml:"ID" json:"id,omitzero"`
		Alias []LocalizedString `xml:"Alias" json:"alias,omitempty"`
	} `xml:"Identification" json:"identification,omitzero"`
	Status          string `xml:"Status" json:"status,omitempty"`   // enum: Draft, Interim, Final
	Version         string `xml:"Version" json:"version,omitempty"` // pattern: (0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){0,3}
	RevisionHistory struct {
		Revision []Revision `xml:"Revision" json:"revision,omitempty"`
	} `xml:"RevisionHistory" json:"revision_history,omitzero"`
	InitialReleaseDate string     `xml:"InitialReleaseDate" json:"initial_release_date,omitempty"`
	CurrentReleaseDate string     `xml:"CurrentReleaseDate" json:"current_release_date,omitempty"`
	Generator          *Generator `xml:"Generator" json:"generator,omitempty"`
}

type Revision struct {
	Number      string          `xml:"Number" json:"number,omitempty"` // pattern: (0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){0,3}
	Date        string          `xml:"Date" json:"date,omitempty"`
	Description LocalizedString `xml:"Description" json:"description,omitzero"`
}

type Generator struct {
	Engine *LocalizedString `xml:"Engine" json:"engine,omitempty"`
	Date   string           `xml:"Date" json:"date,omitempty"`
}

// Notes is the DocumentNotes of a document and the Notes of a vulnerability.
type Notes struct {
	Note []Note `xml:"Note" json:"note,omitempty"`
}

type Note struct {
	Title    string `xml:"Title,attr" json:"title,omitempty"`
	Audience string `xml:"Audience,attr" json:"audience,omitempty"`
	Type     string `xml:"Type,attr" json:"type,omitempty"`       // enum: General, Details, Description, Summary, FAQ, Legal Disclaimer, Other
	Ordinal  string `xml:"Ordinal,attr" json:"ordinal,omitempty"` // a positive integer
	Lang     string `xml:"http://www.w3.org/XML/1998/namespace lang,attr" json:"lang,omitempty"`
	Text     string `xml:",chardata" json:"text,omitempty"`
}

type AggregateSeverity struct {
	Namespace string `xml:"Namespace,attr" json:"namespace,omitempty"`
	Lang      string `xml:"http://www.w3.org/XML/1998/namespace lang,attr" json:"lang,omitempty"`
	Text      string `xml:",chardata" json:"text,omitempty"`
}

// References is the DocumentReferences of a document and the References of a
// vulnerability.
type References struct {
	Reference []Reference `xml:"Reference" json:"reference,omitempty"`
}

type Reference struct {
	Type        string          `xml:"Type,attr" json:"type,omitempty"` // enum: External, Self; External when it names none
	URL         string          `xml:"URL" json:"url,omitempty"`
	Description LocalizedString `xml:"Description" json:"description,omitzero"`
}

// Acknowledgments is the Acknowledgments of a document and of a
// vulnerability.
type Acknowledgments struct {
	Acknowledgment []Acknowledgment `xml:"Acknowledgment" json:"acknowledgment,omitempty"`
}

type Acknowledgment struct {
	Name         []LocalizedString `xml:"Name" json:"name,omitempty"`
	Organization []LocalizedString `xml:"Organization" json:"organization,omitempty"`
	Description  *LocalizedString  `xml:"Description" json:"description,omitempty"`
	URL          []string          `xml:"URL" json:"url,omitempty"`
}

type ProductTree struct {
	Branch          []Branch          `xml:"Branch" json:"branch,omitempty"`
	FullProductName []FullProductName `xml:"FullProductName" json:"full_product_name,omitempty"`
	Relationship    []Relationship    `xml:"Relationship" json:"relationship,omitempty"`
	ProductGroups   *ProductGroups    `xml:"ProductGroups" json:"product_groups,omitempty"`
}

type Branch struct {
	Type string `xml:"Type,attr" json:"type,omitempty"` // enum: Vendor, Product Family, Product Name, Product Version, Patch Level, Service Pack, Architecture, Language, Legacy, Specification, Host Name, Realm, Resource
	Name string `xml:"Name,attr" json:"name,omitempty"`
	// CVRF gives a branch either one FullProductName or branches. SUSE: the
	// CVE documents list every build of a cloud image in the Product Name
	// branch of the image (SLES 15 SP4 CHOST Images for Amazon EC2), one
	// FullProductName each.
	FullProductName []FullProductName `xml:"FullProductName" json:"full_product_name,omitempty"`
	Branch          []Branch          `xml:"Branch" json:"branch,omitempty"`
}

type FullProductName struct {
	ProductID string `xml:"ProductID,attr" json:"product_id,omitempty"`
	CPE       string `xml:"CPE,attr" json:"cpe,omitempty"`
	Text      string `xml:",chardata" json:"text,omitempty"`
}

type Relationship struct {
	ProductReference          string            `xml:"ProductReference,attr" json:"product_reference,omitempty"`
	RelationType              string            `xml:"RelationType,attr" json:"relation_type,omitempty"` // enum: Default Component Of, Optional Component Of, External Component Of, Installed On, Installed With
	RelatesToProductReference string            `xml:"RelatesToProductReference,attr" json:"relates_to_product_reference,omitempty"`
	FullProductName           []FullProductName `xml:"FullProductName" json:"full_product_name,omitempty"`
}

type ProductGroups struct {
	Group []Group `xml:"Group" json:"group,omitempty"`
}

type Group struct {
	GroupID     string           `xml:"GroupID,attr" json:"group_id,omitempty"`
	Description *LocalizedString `xml:"Description" json:"description,omitempty"`
	ProductID   []string         `xml:"ProductID" json:"product_id,omitempty"`
}

type Vulnerability struct {
	Ordinal         string           `xml:"Ordinal,attr" json:"ordinal,omitempty"` // a positive integer
	Title           *LocalizedString `xml:"Title" json:"title,omitempty"`
	ID              *VulnerabilityID `xml:"ID" json:"id,omitempty"`
	Notes           *Notes           `xml:"Notes" json:"notes,omitempty"`
	DiscoveryDate   string           `xml:"DiscoveryDate" json:"discovery_date,omitempty"`
	ReleaseDate     string           `xml:"ReleaseDate" json:"release_date,omitempty"`
	Involvements    *Involvements    `xml:"Involvements" json:"involvements,omitempty"`
	CVE             string           `xml:"CVE" json:"cve,omitempty"` // pattern: CVE-[0-9\-]+
	CWE             []CWE            `xml:"CWE" json:"cwe,omitempty"`
	ProductStatuses *ProductStatuses `xml:"ProductStatuses" json:"product_statuses,omitempty"`
	Threats         *Threats         `xml:"Threats" json:"threats,omitempty"`
	CVSSScoreSets   *CVSSScoreSets   `xml:"CVSSScoreSets" json:"cvss_score_sets,omitempty"`
	Remediations    *Remediations    `xml:"Remediations" json:"remediations,omitempty"`
	References      *References      `xml:"References" json:"references,omitempty"`
	Acknowledgments *Acknowledgments `xml:"Acknowledgments" json:"acknowledgments,omitempty"`
}

type VulnerabilityID struct {
	SystemName string `xml:"SystemName,attr" json:"system_name,omitempty"`
	Text       string `xml:",chardata" json:"text,omitempty"`
}

type Involvements struct {
	Involvement []Involvement `xml:"Involvement" json:"involvement,omitempty"`
}

type Involvement struct {
	Party       string           `xml:"Party,attr" json:"party,omitempty"`   // enum: Vendor, Discoverer, Coordinator, User, Other
	Status      string           `xml:"Status,attr" json:"status,omitempty"` // enum: Open, Disputed, In Progress, Completed, Contact Attempted, Not Contacted
	Description *LocalizedString `xml:"Description" json:"description,omitempty"`
}

type CWE struct {
	ID   string `xml:"ID,attr" json:"id,omitempty"` // pattern: CWE-[1-9]\d{0,5}
	Lang string `xml:"http://www.w3.org/XML/1998/namespace lang,attr" json:"lang,omitempty"`
	Text string `xml:",chardata" json:"text,omitempty"`
}

type ProductStatuses struct {
	Status []Status `xml:"Status" json:"status,omitempty"`
}

type Status struct {
	Type      string   `xml:"Type,attr" json:"type,omitempty"` // enum: First Affected, First Fixed, Fixed, Known Affected, Known Not Affected, Last Affected, Recommended
	ProductID []string `xml:"ProductID" json:"product_id,omitempty"`
}

type Threats struct {
	Threat []Threat `xml:"Threat" json:"threat,omitempty"`
}

type Threat struct {
	Type        string          `xml:"Type,attr" json:"type,omitempty"` // enum: Impact, Exploit Status, Target Set
	Date        string          `xml:"Date,attr" json:"date,omitempty"`
	Description LocalizedString `xml:"Description" json:"description,omitzero"`
	ProductID   []string        `xml:"ProductID" json:"product_id,omitempty"`
	GroupID     []string        `xml:"GroupID" json:"group_id,omitempty"`
}

type CVSSScoreSets struct {
	ScoreSetV2 []ScoreSetV2 `xml:"ScoreSetV2" json:"score_set_v2,omitempty"` // CVRF 1.2
	ScoreSetV3 []ScoreSetV3 `xml:"ScoreSetV3" json:"score_set_v3,omitempty"` // CVRF 1.2
	// CVRF 1.1. SUSE: the image advisories (SUSE-IU) write it in documents
	// that declare 1.2, with CVSS v2 vectors.
	ScoreSet []ScoreSet `xml:"ScoreSet" json:"score_set,omitempty"`
}

type ScoreSetV2 struct {
	BaseScoreV2          string   `xml:"BaseScoreV2" json:"base_score_v2,omitempty"`
	TemporalScoreV2      string   `xml:"TemporalScoreV2" json:"temporal_score_v2,omitempty"`
	EnvironmentalScoreV2 string   `xml:"EnvironmentalScoreV2" json:"environmental_score_v2,omitempty"`
	VectorV2             string   `xml:"VectorV2" json:"vector_v2,omitempty"`
	ProductID            []string `xml:"ProductID" json:"product_id,omitempty"`
}

type ScoreSetV3 struct {
	BaseScoreV3          string   `xml:"BaseScoreV3" json:"base_score_v3,omitempty"`
	TemporalScoreV3      string   `xml:"TemporalScoreV3" json:"temporal_score_v3,omitempty"`
	EnvironmentalScoreV3 string   `xml:"EnvironmentalScoreV3" json:"environmental_score_v3,omitempty"`
	VectorV3             string   `xml:"VectorV3" json:"vector_v3,omitempty"`
	ProductID            []string `xml:"ProductID" json:"product_id,omitempty"`
}

// ScoreSet is the score set of CVRF 1.1.
type ScoreSet struct {
	BaseScore          string   `xml:"BaseScore" json:"base_score,omitempty"`
	TemporalScore      string   `xml:"TemporalScore" json:"temporal_score,omitempty"`
	EnvironmentalScore string   `xml:"EnvironmentalScore" json:"environmental_score,omitempty"`
	Vector             string   `xml:"Vector" json:"vector,omitempty"`
	ProductID          []string `xml:"ProductID" json:"product_id,omitempty"`
}

type Remediations struct {
	Remediation []Remediation `xml:"Remediation" json:"remediation,omitempty"`
}

type Remediation struct {
	Type        string            `xml:"Type,attr" json:"type,omitempty"` // enum: Workaround, Mitigation, Vendor Fix, None Available, Will Not Fix
	Date        string            `xml:"Date,attr" json:"date,omitempty"`
	Description LocalizedString   `xml:"Description" json:"description,omitzero"`
	Entitlement []LocalizedString `xml:"Entitlement" json:"entitlement,omitempty"`
	URL         string            `xml:"URL" json:"url,omitempty"`
	ProductID   []string          `xml:"ProductID" json:"product_id,omitempty"`
	GroupID     []string          `xml:"GroupID" json:"group_id,omitempty"`
}
