// Package oval holds the types of an OVAL (Open Vulnerability and Assessment
// Language) definitions document, which the fetchers of the sources that
// publish OVAL share, and writes a document into a fetcher's tree.
//
// The types follow the OVAL Definitions Model 5.11.2,
// https://github.com/OVAL-Community/OVAL/tree/5.11.2/oval-schemas. The 5.x
// versions only add to each other, so a document of any of the versions the
// sources declare (5.5 to 5.11.2) is read whole. Of the tests the platform
// schemas define, the types hold those the sources write, each with its object
// and state: rpminfo, rpmverifyfile and dpkginfo (linux), textfilecontent54
// (independent) and uname (unix). A ds:Signature, which no source writes, is
// not read.
//
// OVAL leaves the end of a definition's metadata open to whatever a publisher
// adds, and every source adds something of its own there. What the sources add
// is kept in the fields commented with their names, so that the raw data holds
// what upstream wrote.
//
// The JSON names are the XML names, with the name of an element that repeats
// for the slice that holds it; the children of a criteria keep their names of
// old, criterias, criterions and extend_definitions. Where a test, object or
// state has an attribute and a child element of one name (version), the
// attribute is attr_version. A state's entities are pointers, so that an
// entity a state names is told from one it does not.
package oval

import (
	"encoding/xml"
	"reflect"
	"strings"

	"github.com/pkg/errors"
)

// OvalDefinitions is an oval_definitions document.
type OvalDefinitions struct {
	Generator   Generator   `xml:"generator" json:"generator,omitzero"`
	Definitions Definitions `xml:"definitions" json:"definitions,omitzero"`
	Tests       Tests       `xml:"tests" json:"tests,omitzero"`
	Objects     Objects     `xml:"objects" json:"objects,omitzero"`
	States      States      `xml:"states" json:"states,omitzero"`
	Variables   Variables   `xml:"variables" json:"variables,omitzero"`
}

type Generator struct {
	ProductName    string          `xml:"product_name" json:"product_name,omitempty"`
	ProductVersion string          `xml:"product_version" json:"product_version,omitempty"`
	SchemaVersion  []SchemaVersion `xml:"schema_version" json:"schema_version,omitempty"`
	Timestamp      string          `xml:"timestamp" json:"timestamp,omitempty"`

	ContentVersion string `xml:"content_version" json:"content_version,omitempty"` // Microsoft, Red Hat
	TermsOfUse     string `xml:"terms_of_use" json:"terms_of_use,omitempty"`       // Ubuntu
}

type SchemaVersion struct {
	Text     string `xml:",chardata" json:"text,omitempty"`
	Platform string `xml:"platform,attr" json:"platform,omitempty"`
}

type Definitions struct {
	Definition []Definition `xml:"definition" json:"definition,omitempty"`
}

type Definition struct {
	ID         string   `xml:"id,attr" json:"id,omitempty"`
	Version    string   `xml:"version,attr" json:"version,omitempty"`
	Class      string   `xml:"class,attr" json:"class,omitempty"` // enum: compliance, inventory, miscellaneous, patch, vulnerability
	Deprecated string   `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Metadata   Metadata `xml:"metadata" json:"metadata,omitzero"`
	Notes      Notes    `xml:"notes" json:"notes,omitzero"`
	Criteria   Criteria `xml:"criteria" json:"criteria,omitzero"`
}

type Metadata struct {
	Title       string      `xml:"title" json:"title,omitempty"`
	Affected    []Affected  `xml:"affected" json:"affected,omitempty"`
	Reference   []Reference `xml:"reference" json:"reference,omitempty"`
	Description string      `xml:"description" json:"description,omitempty"`

	Advisory     Advisory `xml:"advisory" json:"advisory,omitzero"`            // AlmaLinux, ALT, Anolis, Oracle, Photon, Red Hat, SUSE, Ubuntu
	Debian       Debian   `xml:"debian" json:"debian,omitzero"`                // Debian
	Patchable    string   `xml:"patchable" json:"patchable,omitempty"`         // Microsoft
	AdvisoryDate string   `xml:"advisory_date" json:"advisory_date,omitempty"` // Microsoft
	AdvisoryID   string   `xml:"advisory_id" json:"advisory_id,omitempty"`     // Microsoft
	Severity     string   `xml:"severity" json:"severity,omitempty"`           // Microsoft
}

type Affected struct {
	Family   string   `xml:"family,attr" json:"family,omitempty"`
	Platform []string `xml:"platform" json:"platform,omitempty"`
	Product  []string `xml:"product" json:"product,omitempty"`
}

type Reference struct {
	Source string `xml:"source,attr" json:"source,omitempty"`
	RefID  string `xml:"ref_id,attr" json:"ref_id,omitempty"`
	RefURL string `xml:"ref_url,attr" json:"ref_url,omitempty"`
}

// Advisory is the advisory element the sources write in a definition's
// metadata. OVAL does not define it: each source writes its own, and each
// field names the sources that write it.
type Advisory struct {
	From     string `xml:"from,attr" json:"from,omitempty"`    // AlmaLinux, ALT, Anolis, Photon, Red Hat, SUSE, Ubuntu
	Severity string `xml:"severity" json:"severity,omitempty"` // AlmaLinux, ALT, Anolis, Oracle, Photon, Red Hat, SUSE, Ubuntu
	Rights   string `xml:"rights" json:"rights,omitempty"`     // AlmaLinux, ALT, Anolis, Oracle, Photon, Red Hat, Ubuntu
	Issued   struct {
		Date string `xml:"date,attr" json:"date,omitempty"`
	} `xml:"issued" json:"issued,omitzero"` // AlmaLinux, ALT, Anolis, Oracle, Photon, Red Hat, SUSE, Ubuntu
	Updated struct {
		Date string `xml:"date,attr" json:"date,omitempty"`
	} `xml:"updated" json:"updated,omitzero"` // AlmaLinux, ALT, Anolis, Photon, Red Hat, SUSE
	Cve []CVE `xml:"cve" json:"cve,omitempty"` // AlmaLinux, ALT, Anolis, Oracle, Photon, Red Hat, SUSE, Ubuntu
	Bdu []struct {
		Text   string `xml:",chardata" json:"text,omitempty"`
		Href   string `xml:"href,attr" json:"href,omitempty"`
		Public string `xml:"public,attr" json:"public,omitempty"`
		Impact string `xml:"impact,attr" json:"impact,omitempty"`
		Cwe    string `xml:"cwe,attr" json:"cwe,omitempty"`
		Cvss   string `xml:"cvss,attr" json:"cvss,omitempty"`
		Cvss3  string `xml:"cvss3,attr" json:"cvss3,omitempty"`
	} `xml:"bdu" json:"bdu,omitempty"` // ALT
	Vuln []struct {
		Text   string `xml:",chardata" json:"text,omitempty"`
		Href   string `xml:"href,attr" json:"href,omitempty"`
		Public string `xml:"public,attr" json:"public,omitempty"`
		Impact string `xml:"impact,attr" json:"impact,omitempty"`
		Cwe    string `xml:"cwe,attr" json:"cwe,omitempty"`
	} `xml:"vuln" json:"vuln,omitempty"` // ALT
	Bugzilla []struct {
		Text string `xml:",chardata" json:"text,omitempty"`
		Href string `xml:"href,attr" json:"href,omitempty"`
		ID   string `xml:"id,attr" json:"id,omitempty"`
	} `xml:"bugzilla" json:"bugzilla,omitempty"` // AlmaLinux, Red Hat, SUSE
	Affected struct {
		Resolution []struct {
			State     string   `xml:"state,attr" json:"state,omitempty"`
			Component []string `xml:"component" json:"component,omitempty"`
		} `xml:"resolution" json:"resolution,omitempty"`
	} `xml:"affected" json:"affected,omitzero"` // Red Hat
	AffectedCpeList struct {
		Cpe []string `xml:"cpe" json:"cpe,omitempty"`
	} `xml:"affected_cpe_list" json:"affected_cpe_list,omitzero"` // AlmaLinux, ALT, Anolis, Oracle, Red Hat, SUSE

	Bug             []string `xml:"bug" json:"bug,omitempty"`                               // Ubuntu
	Ref             []string `xml:"ref" json:"ref,omitempty"`                               // Ubuntu
	PublicDate      string   `xml:"public_date" json:"public_date,omitempty"`               // Ubuntu
	PublicDateAtUsn string   `xml:"public_date_at_usn" json:"public_date_at_usn,omitempty"` // Ubuntu
	Crd             string   `xml:"crd" json:"crd,omitempty"`                               // Ubuntu
	AssignedTo      string   `xml:"assigned_to" json:"assigned_to,omitempty"`               // Ubuntu
	DiscoveredBy    string   `xml:"discovered_by" json:"discovered_by,omitempty"`           // Ubuntu
	DiscoverdBy     string   `xml:"discoverd_by" json:"discoverd_by,omitempty"`             // Ubuntu: discovered_by, misspelt
	Component       string   `xml:"component" json:"component,omitempty"`                   // Ubuntu
	CurrentVersion  string   `xml:"current_version" json:"current_version,omitempty"`       // Ubuntu
}

// CVE is a cve element of an advisory.
type CVE struct {
	Text         string `xml:",chardata" json:"text,omitempty"`
	Href         string `xml:"href,attr" json:"href,omitempty"`
	Public       string `xml:"public,attr" json:"public,omitempty"`               // AlmaLinux, ALT, Anolis, Oracle, Red Hat, Ubuntu
	Impact       string `xml:"impact,attr" json:"impact,omitempty"`               // AlmaLinux, ALT, Anolis, Red Hat, SUSE
	Cwe          string `xml:"cwe,attr" json:"cwe,omitempty"`                     // AlmaLinux, ALT, Anolis, Red Hat
	Cvss         string `xml:"cvss,attr" json:"cvss,omitempty"`                   // ALT
	Cvss2        string `xml:"cvss2,attr" json:"cvss2,omitempty"`                 // Oracle, Red Hat
	Cvss3        string `xml:"cvss3,attr" json:"cvss3,omitempty"`                 // AlmaLinux, ALT, Anolis, Oracle, Red Hat, SUSE
	Cvss4        string `xml:"cvss4,attr" json:"cvss4,omitempty"`                 // SUSE
	Priority     string `xml:"priority,attr" json:"priority,omitempty"`           // Ubuntu
	Severity     string `xml:"severity,attr" json:"severity,omitempty"`           // Ubuntu
	CvssScore    string `xml:"cvss_score,attr" json:"cvss_score,omitempty"`       // Ubuntu
	CvssVector   string `xml:"cvss_vector,attr" json:"cvss_vector,omitempty"`     // Ubuntu
	CvssSeverity string `xml:"cvss_severity,attr" json:"cvss_severity,omitempty"` // Ubuntu
	Usns         string `xml:"usns,attr" json:"usns,omitempty"`                   // Ubuntu
	TestRef      string `xml:"test_ref,attr" json:"test_ref,omitempty"`           // Ubuntu
}

// Debian is the debian element Debian writes in a definition's metadata.
type Debian struct {
	Moreinfo string `xml:"moreinfo" json:"moreinfo,omitempty"`
	Dsa      string `xml:"dsa" json:"dsa,omitempty"`
	Date     string `xml:"date" json:"date,omitempty"`
}

type Notes struct {
	Note []string `xml:"note" json:"note,omitempty"`
}

// Criteria holds its children by kind. The operators OVAL combines them with
// do not depend on their order.
type Criteria struct {
	ApplicabilityCheck string             `xml:"applicability_check,attr" json:"applicability_check,omitempty"`
	Operator           string             `xml:"operator,attr" json:"operator,omitempty"` // enum: AND, ONE, OR, XOR
	Negate             string             `xml:"negate,attr" json:"negate,omitempty"`
	Comment            string             `xml:"comment,attr" json:"comment,omitempty"`
	Criterias          []Criteria         `xml:"criteria" json:"criterias,omitempty"`
	Criterions         []Criterion        `xml:"criterion" json:"criterions,omitempty"`
	ExtendDefinitions  []ExtendDefinition `xml:"extend_definition" json:"extend_definitions,omitempty"`
}

type Criterion struct {
	ApplicabilityCheck string `xml:"applicability_check,attr" json:"applicability_check,omitempty"`
	TestRef            string `xml:"test_ref,attr" json:"test_ref,omitempty"`
	Negate             string `xml:"negate,attr" json:"negate,omitempty"`
	Comment            string `xml:"comment,attr" json:"comment,omitempty"`
}

type ExtendDefinition struct {
	ApplicabilityCheck string `xml:"applicability_check,attr" json:"applicability_check,omitempty"`
	DefinitionRef      string `xml:"definition_ref,attr" json:"definition_ref,omitempty"`
	Negate             string `xml:"negate,attr" json:"negate,omitempty"`
	Comment            string `xml:"comment,attr" json:"comment,omitempty"`
}

type Tests struct {
	RpminfoTest           []RpminfoTest           `xml:"rpminfo_test" json:"rpminfo_test,omitempty"`
	RpmverifyfileTest     []RpmverifyfileTest     `xml:"rpmverifyfile_test" json:"rpmverifyfile_test,omitempty"`
	DpkginfoTest          []DpkginfoTest          `xml:"dpkginfo_test" json:"dpkginfo_test,omitempty"`
	Textfilecontent54Test []Textfilecontent54Test `xml:"textfilecontent54_test" json:"textfilecontent54_test,omitempty"`
	UnameTest             []UnameTest             `xml:"uname_test" json:"uname_test,omitempty"`
}

// Test is a test of a platform schema: every test OVAL defines refers to the
// object it collects and to the states it compares the object's items with.
type Test struct {
	ID             string     `xml:"id,attr" json:"id,omitempty"`
	Version        string     `xml:"version,attr" json:"version,omitempty"`
	CheckExistence string     `xml:"check_existence,attr" json:"check_existence,omitempty"` // enum: all_exist, any_exist, at_least_one_exists, none_exist, only_one_exists
	Check          string     `xml:"check,attr" json:"check,omitempty"`                     // enum: all, at least one, none exist, none satisfy, only one
	StateOperator  string     `xml:"state_operator,attr" json:"state_operator,omitempty"`   // enum: AND, ONE, OR, XOR
	Comment        string     `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated     string     `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes          Notes      `xml:"notes" json:"notes,omitzero"`
	Object         ObjectRef  `xml:"object" json:"object,omitzero"`
	State          []StateRef `xml:"state" json:"state,omitempty"`
}

type (
	RpminfoTest           Test // linux
	RpmverifyfileTest     Test // linux
	DpkginfoTest          Test // linux
	Textfilecontent54Test Test // independent
	UnameTest             Test // unix
)

type ObjectRef struct {
	ObjectRef string `xml:"object_ref,attr" json:"object_ref,omitempty"`
}

type StateRef struct {
	StateRef string `xml:"state_ref,attr" json:"state_ref,omitempty"`
}

type Objects struct {
	RpminfoObject           []RpminfoObject           `xml:"rpminfo_object" json:"rpminfo_object,omitempty"`
	RpmverifyfileObject     []RpmverifyfileObject     `xml:"rpmverifyfile_object" json:"rpmverifyfile_object,omitempty"`
	DpkginfoObject          []DpkginfoObject          `xml:"dpkginfo_object" json:"dpkginfo_object,omitempty"`
	Textfilecontent54Object []Textfilecontent54Object `xml:"textfilecontent54_object" json:"textfilecontent54_object,omitempty"`
	UnameObject             []UnameObject             `xml:"uname_object" json:"uname_object,omitempty"`
}

// EntityObject is an entity of an object: EntitySimpleBaseType, as the
// entities of the objects the types hold restrict it.
type EntityObject struct {
	Text      string `xml:",chardata" json:"text,omitempty"`
	Datatype  string `xml:"datatype,attr" json:"datatype,omitempty"`
	Operation string `xml:"operation,attr" json:"operation,omitempty"`
	Mask      string `xml:"mask,attr" json:"mask,omitempty"`
	VarRef    string `xml:"var_ref,attr" json:"var_ref,omitempty"`
	VarCheck  string `xml:"var_check,attr" json:"var_check,omitempty"`
}

// Set builds an object from other objects, in place of the object's entities.
type Set struct {
	SetOperator     string   `xml:"set_operator,attr" json:"set_operator,omitempty"` // enum: COMPLEMENT, INTERSECTION, UNION
	Set             []Set    `xml:"set" json:"set,omitempty"`
	ObjectReference []string `xml:"object_reference" json:"object_reference,omitempty"`
	Filter          []Filter `xml:"filter" json:"filter,omitempty"`
}

type Filter struct {
	Text   string `xml:",chardata" json:"text,omitempty"`
	Action string `xml:"action,attr" json:"action,omitempty"` // enum: exclude, include
}

type RpminfoObject struct {
	ID         string `xml:"id,attr" json:"id,omitempty"`
	Version    string `xml:"version,attr" json:"version,omitempty"`
	Comment    string `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated string `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes      Notes  `xml:"notes" json:"notes,omitzero"`
	Set        Set    `xml:"set" json:"set,omitzero"`
	Behaviors  struct {
		Filepaths string `xml:"filepaths,attr" json:"filepaths,omitempty"`
	} `xml:"behaviors" json:"behaviors,omitzero"`
	Name   EntityObject `xml:"name" json:"name,omitzero"`
	Filter []Filter     `xml:"filter" json:"filter,omitempty"`
}

type RpmverifyfileObject struct {
	ID          string `xml:"id,attr" json:"id,omitempty"`
	AttrVersion string `xml:"version,attr" json:"attr_version,omitempty"`
	Comment     string `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated  string `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes       Notes  `xml:"notes" json:"notes,omitzero"`
	Set         Set    `xml:"set" json:"set,omitzero"`
	Behaviors   struct {
		Nolinkto      string `xml:"nolinkto,attr" json:"nolinkto,omitempty"`
		Nomd5         string `xml:"nomd5,attr" json:"nomd5,omitempty"`
		Nosize        string `xml:"nosize,attr" json:"nosize,omitempty"`
		Nouser        string `xml:"nouser,attr" json:"nouser,omitempty"`
		Nogroup       string `xml:"nogroup,attr" json:"nogroup,omitempty"`
		Nomtime       string `xml:"nomtime,attr" json:"nomtime,omitempty"`
		Nomode        string `xml:"nomode,attr" json:"nomode,omitempty"`
		Nordev        string `xml:"nordev,attr" json:"nordev,omitempty"`
		Noconfigfiles string `xml:"noconfigfiles,attr" json:"noconfigfiles,omitempty"`
		Noghostfiles  string `xml:"noghostfiles,attr" json:"noghostfiles,omitempty"`
		Nofiledigest  string `xml:"nofiledigest,attr" json:"nofiledigest,omitempty"`
		Nocaps        string `xml:"nocaps,attr" json:"nocaps,omitempty"`
	} `xml:"behaviors" json:"behaviors,omitzero"`
	Name     EntityObject `xml:"name" json:"name,omitzero"`
	Epoch    EntityObject `xml:"epoch" json:"epoch,omitzero"`
	Version  EntityObject `xml:"version" json:"version,omitzero"`
	Release  EntityObject `xml:"release" json:"release,omitzero"`
	Arch     EntityObject `xml:"arch" json:"arch,omitzero"`
	Filepath EntityObject `xml:"filepath" json:"filepath,omitzero"`
	Filter   []Filter     `xml:"filter" json:"filter,omitempty"`
}

type DpkginfoObject struct {
	ID         string       `xml:"id,attr" json:"id,omitempty"`
	Version    string       `xml:"version,attr" json:"version,omitempty"`
	Comment    string       `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated string       `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes      Notes        `xml:"notes" json:"notes,omitzero"`
	Set        Set          `xml:"set" json:"set,omitzero"`
	Name       EntityObject `xml:"name" json:"name,omitzero"`
	Filter     []Filter     `xml:"filter" json:"filter,omitempty"`
}

// Textfilecontent54Object names the file it reads either by filepath or by
// path and filename.
type Textfilecontent54Object struct {
	ID         string `xml:"id,attr" json:"id,omitempty"`
	Version    string `xml:"version,attr" json:"version,omitempty"`
	Comment    string `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated string `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes      Notes  `xml:"notes" json:"notes,omitzero"`
	Set        Set    `xml:"set" json:"set,omitzero"`
	Behaviors  struct {
		MaxDepth          string `xml:"max_depth,attr" json:"max_depth,omitempty"`
		Recurse           string `xml:"recurse,attr" json:"recurse,omitempty"`
		RecurseDirection  string `xml:"recurse_direction,attr" json:"recurse_direction,omitempty"`
		RecurseFileSystem string `xml:"recurse_file_system,attr" json:"recurse_file_system,omitempty"`
		WindowsView       string `xml:"windows_view,attr" json:"windows_view,omitempty"`
		IgnoreCase        string `xml:"ignore_case,attr" json:"ignore_case,omitempty"`
		Multiline         string `xml:"multiline,attr" json:"multiline,omitempty"`
		Singleline        string `xml:"singleline,attr" json:"singleline,omitempty"`
	} `xml:"behaviors" json:"behaviors,omitzero"`
	Filepath EntityObject `xml:"filepath" json:"filepath,omitzero"`
	Path     EntityObject `xml:"path" json:"path,omitzero"`
	Filename EntityObject `xml:"filename" json:"filename,omitzero"`
	Pattern  EntityObject `xml:"pattern" json:"pattern,omitzero"`
	Instance EntityObject `xml:"instance" json:"instance,omitzero"`
	Filter   []Filter     `xml:"filter" json:"filter,omitempty"`
}

// UnameObject has no entities: there is one uname to collect.
type UnameObject struct {
	ID         string `xml:"id,attr" json:"id,omitempty"`
	Version    string `xml:"version,attr" json:"version,omitempty"`
	Comment    string `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated string `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes      Notes  `xml:"notes" json:"notes,omitzero"`
}

type States struct {
	RpminfoState           []RpminfoState           `xml:"rpminfo_state" json:"rpminfo_state,omitempty"`
	RpmverifyfileState     []RpmverifyfileState     `xml:"rpmverifyfile_state" json:"rpmverifyfile_state,omitempty"`
	DpkginfoState          []DpkginfoState          `xml:"dpkginfo_state" json:"dpkginfo_state,omitempty"`
	Textfilecontent54State []Textfilecontent54State `xml:"textfilecontent54_state" json:"textfilecontent54_state,omitempty"`
	UnameState             []UnameState             `xml:"uname_state" json:"uname_state,omitempty"`
}

// EntityState is an entity of a state: EntityStateSimpleBaseType, as the
// entities of the states the types hold restrict it. A state holds each of its
// entities as a pointer that is omitted when nil only, so that an entity the
// state names, even an empty one, is told from one it does not name.
type EntityState struct {
	Text           string `xml:",chardata" json:"text,omitempty"`
	Datatype       string `xml:"datatype,attr" json:"datatype,omitempty"`
	Operation      string `xml:"operation,attr" json:"operation,omitempty"`
	Mask           string `xml:"mask,attr" json:"mask,omitempty"`
	VarRef         string `xml:"var_ref,attr" json:"var_ref,omitempty"`
	VarCheck       string `xml:"var_check,attr" json:"var_check,omitempty"`
	EntityCheck    string `xml:"entity_check,attr" json:"entity_check,omitempty"`
	CheckExistence string `xml:"check_existence,attr" json:"check_existence,omitempty"`
}

type RpminfoState struct {
	ID             string       `xml:"id,attr" json:"id,omitempty"`
	AttrVersion    string       `xml:"version,attr" json:"attr_version,omitempty"`
	Operator       string       `xml:"operator,attr" json:"operator,omitempty"`
	Comment        string       `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated     string       `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes          Notes        `xml:"notes" json:"notes,omitzero"`
	Name           *EntityState `xml:"name" json:"name,omitzero"`
	Arch           *EntityState `xml:"arch" json:"arch,omitzero"`
	Epoch          *EntityState `xml:"epoch" json:"epoch,omitzero"`
	Release        *EntityState `xml:"release" json:"release,omitzero"`
	Version        *EntityState `xml:"version" json:"version,omitzero"`
	Evr            *EntityState `xml:"evr" json:"evr,omitzero"`
	SignatureKeyid *EntityState `xml:"signature_keyid" json:"signature_keyid,omitzero"`
	ExtendedName   *EntityState `xml:"extended_name" json:"extended_name,omitzero"`
	Filepath       *EntityState `xml:"filepath" json:"filepath,omitzero"`
}

type RpmverifyfileState struct {
	ID                 string       `xml:"id,attr" json:"id,omitempty"`
	AttrVersion        string       `xml:"version,attr" json:"attr_version,omitempty"`
	Operator           string       `xml:"operator,attr" json:"operator,omitempty"`
	Comment            string       `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated         string       `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes              Notes        `xml:"notes" json:"notes,omitzero"`
	Name               *EntityState `xml:"name" json:"name,omitzero"`
	Epoch              *EntityState `xml:"epoch" json:"epoch,omitzero"`
	Version            *EntityState `xml:"version" json:"version,omitzero"`
	Release            *EntityState `xml:"release" json:"release,omitzero"`
	Arch               *EntityState `xml:"arch" json:"arch,omitzero"`
	Filepath           *EntityState `xml:"filepath" json:"filepath,omitzero"`
	ExtendedName       *EntityState `xml:"extended_name" json:"extended_name,omitzero"`
	SizeDiffers        *EntityState `xml:"size_differs" json:"size_differs,omitzero"`
	ModeDiffers        *EntityState `xml:"mode_differs" json:"mode_differs,omitzero"`
	Md5Differs         *EntityState `xml:"md5_differs" json:"md5_differs,omitzero"`
	FiledigestDiffers  *EntityState `xml:"filedigest_differs" json:"filedigest_differs,omitzero"`
	DeviceDiffers      *EntityState `xml:"device_differs" json:"device_differs,omitzero"`
	LinkMismatch       *EntityState `xml:"link_mismatch" json:"link_mismatch,omitzero"`
	OwnershipDiffers   *EntityState `xml:"ownership_differs" json:"ownership_differs,omitzero"`
	GroupDiffers       *EntityState `xml:"group_differs" json:"group_differs,omitzero"`
	MtimeDiffers       *EntityState `xml:"mtime_differs" json:"mtime_differs,omitzero"`
	CapabilitiesDiffer *EntityState `xml:"capabilities_differ" json:"capabilities_differ,omitzero"`
	ConfigurationFile  *EntityState `xml:"configuration_file" json:"configuration_file,omitzero"`
	DocumentationFile  *EntityState `xml:"documentation_file" json:"documentation_file,omitzero"`
	GhostFile          *EntityState `xml:"ghost_file" json:"ghost_file,omitzero"`
	LicenseFile        *EntityState `xml:"license_file" json:"license_file,omitzero"`
	ReadmeFile         *EntityState `xml:"readme_file" json:"readme_file,omitzero"`
}

type DpkginfoState struct {
	ID          string       `xml:"id,attr" json:"id,omitempty"`
	AttrVersion string       `xml:"version,attr" json:"attr_version,omitempty"`
	Operator    string       `xml:"operator,attr" json:"operator,omitempty"`
	Comment     string       `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated  string       `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes       Notes        `xml:"notes" json:"notes,omitzero"`
	Name        *EntityState `xml:"name" json:"name,omitzero"`
	Arch        *EntityState `xml:"arch" json:"arch,omitzero"`
	Epoch       *EntityState `xml:"epoch" json:"epoch,omitzero"`
	Release     *EntityState `xml:"release" json:"release,omitzero"`
	Version     *EntityState `xml:"version" json:"version,omitzero"`
	Evr         *EntityState `xml:"evr" json:"evr,omitzero"`
}

type Textfilecontent54State struct {
	ID            string       `xml:"id,attr" json:"id,omitempty"`
	Version       string       `xml:"version,attr" json:"version,omitempty"`
	Operator      string       `xml:"operator,attr" json:"operator,omitempty"`
	Comment       string       `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated    string       `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes         Notes        `xml:"notes" json:"notes,omitzero"`
	Filepath      *EntityState `xml:"filepath" json:"filepath,omitzero"`
	Path          *EntityState `xml:"path" json:"path,omitzero"`
	Filename      *EntityState `xml:"filename" json:"filename,omitzero"`
	Pattern       *EntityState `xml:"pattern" json:"pattern,omitzero"`
	Instance      *EntityState `xml:"instance" json:"instance,omitzero"`
	Text          *EntityState `xml:"text" json:"text,omitzero"`
	Subexpression *EntityState `xml:"subexpression" json:"subexpression,omitzero"`
	WindowsView   *EntityState `xml:"windows_view" json:"windows_view,omitzero"`
}

type UnameState struct {
	ID            string       `xml:"id,attr" json:"id,omitempty"`
	Version       string       `xml:"version,attr" json:"version,omitempty"`
	Operator      string       `xml:"operator,attr" json:"operator,omitempty"`
	Comment       string       `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated    string       `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes         Notes        `xml:"notes" json:"notes,omitzero"`
	MachineClass  *EntityState `xml:"machine_class" json:"machine_class,omitzero"`
	NodeName      *EntityState `xml:"node_name" json:"node_name,omitzero"`
	OsName        *EntityState `xml:"os_name" json:"os_name,omitzero"`
	OsRelease     *EntityState `xml:"os_release" json:"os_release,omitzero"`
	OsVersion     *EntityState `xml:"os_version" json:"os_version,omitzero"`
	ProcessorType *EntityState `xml:"processor_type" json:"processor_type,omitzero"`
}

type Variables struct {
	ConstantVariable []ConstantVariable `xml:"constant_variable" json:"constant_variable,omitempty"`
	ExternalVariable []ExternalVariable `xml:"external_variable" json:"external_variable,omitempty"`
	LocalVariable    []LocalVariable    `xml:"local_variable" json:"local_variable,omitempty"`
}

type ConstantVariable struct {
	ID         string   `xml:"id,attr" json:"id,omitempty"`
	Version    string   `xml:"version,attr" json:"version,omitempty"`
	Datatype   string   `xml:"datatype,attr" json:"datatype,omitempty"`
	Comment    string   `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated string   `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes      Notes    `xml:"notes" json:"notes,omitzero"`
	Value      []string `xml:"value" json:"value,omitempty"`
}

type ExternalVariable struct {
	ID            string `xml:"id,attr" json:"id,omitempty"`
	Version       string `xml:"version,attr" json:"version,omitempty"`
	Datatype      string `xml:"datatype,attr" json:"datatype,omitempty"`
	Comment       string `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated    string `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes         Notes  `xml:"notes" json:"notes,omitzero"`
	PossibleValue []struct {
		Text string `xml:",chardata" json:"text,omitempty"`
		Hint string `xml:"hint,attr" json:"hint,omitempty"`
	} `xml:"possible_value" json:"possible_value,omitempty"`
	PossibleRestriction []struct {
		Operator    string `xml:"operator,attr" json:"operator,omitempty"`
		Hint        string `xml:"hint,attr" json:"hint,omitempty"`
		Restriction []struct {
			Text      string `xml:",chardata" json:"text,omitempty"`
			Operation string `xml:"operation,attr" json:"operation,omitempty"`
		} `xml:"restriction" json:"restriction,omitempty"`
	} `xml:"possible_restriction" json:"possible_restriction,omitempty"`
}

// LocalVariable is built from one component.
type LocalVariable struct {
	ID         string `xml:"id,attr" json:"id,omitempty"`
	Version    string `xml:"version,attr" json:"version,omitempty"`
	Datatype   string `xml:"datatype,attr" json:"datatype,omitempty"`
	Comment    string `xml:"comment,attr" json:"comment,omitempty"`
	Deprecated string `xml:"deprecated,attr" json:"deprecated,omitempty"`
	Notes      Notes  `xml:"notes" json:"notes,omitzero"`
	Component
}

// Component is one component of a local variable or of a function: the value
// of an item's field, of a variable or of a literal, or what a function makes
// of further components. Only one of its fields is set. They are omitted when
// nil only, as an empty literal is a component of its own.
type Component struct {
	ObjectComponent   *ObjectComponent   `xml:"object_component" json:"object_component,omitzero"`
	VariableComponent *VariableComponent `xml:"variable_component" json:"variable_component,omitzero"`
	LiteralComponent  *LiteralComponent  `xml:"literal_component" json:"literal_component,omitzero"`
	Arithmetic        *struct {
		ArithmeticOperation string     `xml:"arithmetic_operation,attr" json:"arithmetic_operation,omitempty"` // enum: add, multiply
		Components          Components `xml:",any" json:"components,omitempty"`
	} `xml:"arithmetic" json:"arithmetic,omitzero"`
	Begin *struct {
		Character  string     `xml:"character,attr" json:"character,omitempty"`
		Components Components `xml:",any" json:"components,omitempty"`
	} `xml:"begin" json:"begin,omitzero"`
	Concat *struct {
		Components Components `xml:",any" json:"components,omitempty"`
	} `xml:"concat" json:"concat,omitzero"`
	End *struct {
		Character  string     `xml:"character,attr" json:"character,omitempty"`
		Components Components `xml:",any" json:"components,omitempty"`
	} `xml:"end" json:"end,omitzero"`
	EscapeRegex *struct {
		Components Components `xml:",any" json:"components,omitempty"`
	} `xml:"escape_regex" json:"escape_regex,omitzero"`
	Split *struct {
		Delimiter  string     `xml:"delimiter,attr" json:"delimiter,omitempty"`
		Components Components `xml:",any" json:"components,omitempty"`
	} `xml:"split" json:"split,omitzero"`
	Substring *struct {
		SubstringStart  string     `xml:"substring_start,attr" json:"substring_start,omitempty"`
		SubstringLength string     `xml:"substring_length,attr" json:"substring_length,omitempty"`
		Components      Components `xml:",any" json:"components,omitempty"`
	} `xml:"substring" json:"substring,omitzero"`
	TimeDifference *struct {
		Format1    string     `xml:"format_1,attr" json:"format_1,omitempty"`
		Format2    string     `xml:"format_2,attr" json:"format_2,omitempty"`
		Components Components `xml:",any" json:"components,omitempty"`
	} `xml:"time_difference" json:"time_difference,omitzero"`
	RegexCapture *struct {
		Pattern    string     `xml:"pattern,attr" json:"pattern,omitempty"`
		Components Components `xml:",any" json:"components,omitempty"`
	} `xml:"regex_capture" json:"regex_capture,omitzero"`
	Unique *struct {
		Components Components `xml:",any" json:"components,omitempty"`
	} `xml:"unique" json:"unique,omitzero"`
	Count *struct {
		Components Components `xml:",any" json:"components,omitempty"`
	} `xml:"count" json:"count,omitzero"`
	GlobToRegex *struct {
		GlobNoescape string     `xml:"glob_noescape,attr" json:"glob_noescape,omitempty"`
		Components   Components `xml:",any" json:"components,omitempty"`
	} `xml:"glob_to_regex" json:"glob_to_regex,omitzero"`
}

type ObjectComponent struct {
	ObjectRef   string `xml:"object_ref,attr" json:"object_ref,omitempty"`
	ItemField   string `xml:"item_field,attr" json:"item_field,omitempty"`
	RecordField string `xml:"record_field,attr" json:"record_field,omitempty"`
}

type VariableComponent struct {
	VarRef string `xml:"var_ref,attr" json:"var_ref,omitempty"`
}

type LiteralComponent struct {
	Text     string `xml:",chardata" json:"text,omitempty"`
	Datatype string `xml:"datatype,attr" json:"datatype,omitempty"`
}

// Components are the components a function takes, in the order they are
// written: concat and time_difference depend on it.
type Components []Component

// UnmarshalXML reads one component of a function, which encoding/xml hands it
// for each child element of the function in turn. The component is read into
// the field of Component whose xml name is the element's.
func (cs *Components) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var c Component
	rv := reflect.ValueOf(&c).Elem()
	names := make([]string, 0, rv.NumField())
	for i := range rv.NumField() {
		name, _, _ := strings.Cut(rv.Type().Field(i).Tag.Get("xml"), ",")
		if name != start.Name.Local {
			names = append(names, name)
			continue
		}
		p := reflect.New(rv.Field(i).Type().Elem())
		if err := d.DecodeElement(p.Interface(), &start); err != nil {
			return errors.Wrapf(err, "decode %s", start.Name.Local)
		}
		rv.Field(i).Set(p)
		*cs = append(*cs, c)
		return nil
	}
	return errors.Errorf("unexpected component. expected: %q, actual: %q", names, start.Name.Local)
}
