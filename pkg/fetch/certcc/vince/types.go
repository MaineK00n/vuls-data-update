package vince

import (
	"cmp"
	"slices"
)

// VulnerabilityNote is one file of the output: a note as the API serves it,
// and what the per-note endpoints serve for it. Which of those it holds
// depends on the note's kind (see VUReport.VulNote).
type VulnerabilityNote struct {
	Note VUReport `json:"note"`

	// Vuls, Vendors and VendorVuls are /{id}/vuls/, /{id}/vendors/ and
	// /{id}/vendors/vuls/ of a note written in VINCE.
	Vuls       []NoteVulnerability `json:"vuls,omitempty"`
	Vendors    []Vendor            `json:"vendors,omitempty"`
	VendorVuls []VendorVulStatus   `json:"vendor_vuls,omitempty"`

	// VendorRecords is /{id}/vendors/ of a note from before VINCE.
	VendorRecords []VendorRecord `json:"vendor_records,omitempty"`
}

// VUReport is a note, as /{year}/{month}/ and /{id}/ serve it
// (vincepub.serializers.VUReportSerializer).
type VUReport struct {
	VUID                                string   `json:"vuid"`
	IDNumber                            string   `json:"idnumber"`
	Name                                string   `json:"name"`
	Keywords                            []string `json:"keywords,omitempty"`
	Overview                            string   `json:"overview,omitempty"`
	CleanDesc                           string   `json:"clean_desc,omitempty"`
	Impact                              string   `json:"impact,omitempty"`
	Resolution                          string   `json:"resolution,omitempty"`
	Workarounds                         string   `json:"workarounds,omitempty"`
	SysAffected                         string   `json:"sysaffected,omitempty"`
	Thanks                              string   `json:"thanks,omitempty"`
	Author                              string   `json:"author,omitempty"`
	Public                              []string `json:"public,omitempty"`
	CVEIDs                              []string `json:"cveids,omitempty"`
	CERTAdvisory                        string   `json:"certadvisory,omitempty"`
	USCERTTechnicalAlert                string   `json:"uscerttechnicalalert,omitempty"`
	DateCreated                         string   `json:"datecreated,omitempty"`
	PublicDate                          string   `json:"publicdate,omitempty"`
	DateFirstPublished                  string   `json:"datefirstpublished,omitempty"`
	DateUpdated                         string   `json:"dateupdated,omitempty"`
	Revision                            int      `json:"revision"`
	VRDAD1DirectReport                  string   `json:"vrda_d1_directreport,omitempty"`
	VRDAD1Population                    string   `json:"vrda_d1_population,omitempty"`
	VRDAD1Impact                        string   `json:"vrda_d1_impact,omitempty"`
	CAMWidelyKnown                      string   `json:"cam_widelyknown,omitempty"`
	CAMExploitation                     string   `json:"cam_exploitation,omitempty"`
	CAMInternetInfrastructure           string   `json:"cam_internetinfrastructure,omitempty"`
	CAMPopulation                       string   `json:"cam_population,omitempty"`
	CAMImpact                           string   `json:"cam_impact,omitempty"`
	CAMEaseOfExploitation               string   `json:"cam_easeofexploitation,omitempty"`
	CAMAttackerAccessRequired           string   `json:"cam_attackeraccessrequired,omitempty"`
	CAMScoreCurrent                     string   `json:"cam_scorecurrent,omitempty"`
	CAMScoreCurrentWidelyKnown          string   `json:"cam_scorecurrentwidelyknown,omitempty"`
	CAMScoreCurrentWidelyKnownExploited string   `json:"cam_scorecurrentwidelyknownexploited,omitempty"`
	IPProtocol                          string   `json:"ipprotocol,omitempty"`
	CVSSAccessVector                    string   `json:"cvss_accessvector,omitempty"`
	CVSSAccessComplexity                string   `json:"cvss_accesscomplexity,omitempty"`
	CVSSAuthentication                  string   `json:"cvss_authentication,omitempty"`
	CVSSConfidentialityImpact           string   `json:"cvss_confidentialityimpact,omitempty"`
	CVSSIntegrityImpact                 string   `json:"cvss_integrityimpact,omitempty"`
	CVSSAvailabilityImpact              string   `json:"cvss_availabilityimpact,omitempty"`
	CVSSExploitablity                   string   `json:"cvss_exploitablity,omitempty"`
	CVSSRemediationLevel                string   `json:"cvss_remediationlevel,omitempty"`
	CVSSReportConfidence                string   `json:"cvss_reportconfidence,omitempty"`
	CVSSCollateralDamagePotential       string   `json:"cvss_collateraldamagepotential,omitempty"`
	CVSSTargetDistribution              string   `json:"cvss_targetdistribution,omitempty"`
	CVSSSecurityRequirementsCR          string   `json:"cvss_securityrequirementscr,omitempty"`
	CVSSSecurityRequirementsIR          string   `json:"cvss_securityrequirementsir,omitempty"`
	CVSSSecurityRequirementsAR          string   `json:"cvss_securityrequirementsar,omitempty"`
	CVSSBaseScore                       string   `json:"cvss_basescore,omitempty"`
	CVSSBaseVector                      string   `json:"cvss_basevector,omitempty"`
	CVSSTemporalScore                   string   `json:"cvss_temporalscore,omitempty"`
	CVSSEnvironmentalScore              string   `json:"cvss_environmentalscore,omitempty"`
	CVSSEnvironmentalVector             string   `json:"cvss_environmentalvector,omitempty"`
	Metric                              *float64 `json:"metric,omitempty"`

	// VulNote is set on a note written in VINCE, and null on one from
	// before it.
	VulNote *int `json:"vulnote,omitempty"`
}

// NoteVulnerability is one element of /{id}/vuls/ of a note written in VINCE
// (vincepub.serializers.VulSerializer).
type NoteVulnerability struct {
	Note          string `json:"note"`
	CVE           string `json:"cve,omitempty"`
	Description   string `json:"description,omitempty"`
	UID           string `json:"uid,omitempty"`
	CaseIncrement int    `json:"case_increment"`
	DateAdded     string `json:"date_added,omitempty"`
	DateUpdated   string `json:"dateupdated,omitempty"`
}

// Vendor is one element of /{id}/vendors/ of a note written in VINCE
// (vincepub.serializers.VendorSerializer).
type Vendor struct {
	Note          string `json:"note"`
	ContactDate   string `json:"contact_date,omitempty"`
	Vendor        string `json:"vendor"`
	References    string `json:"references,omitempty"`
	Statement     string `json:"statement,omitempty"`
	DateUpdated   string `json:"dateupdated,omitempty"`
	StatementDate string `json:"statement_date,omitempty"`
	Addendum      string `json:"addendum,omitempty"`
}

// VendorVulStatus is one element of /{id}/vendors/vuls/ of a note written in
// VINCE: the status of one vendor for one vulnerability
// (vincepub.serializers.VendorVulSerializer).
type VendorVulStatus struct {
	Vul         string `json:"vul"`
	Vendor      string `json:"vendor"`
	Status      string `json:"status"`
	DateAdded   string `json:"date_added,omitempty"`
	DateUpdated string `json:"dateupdated,omitempty"`
	References  string `json:"references,omitempty"`
	Statement   string `json:"statement,omitempty"`
}

// VendorRecord is one element of /{id}/vendors/ of a note from before VINCE
// (vincepub.serializers.VendorRecordSerializer).
type VendorRecord struct {
	VUID              string `json:"vuid"`
	IDNumber          string `json:"idnumber"`
	VendorRecordID    string `json:"vendorrecordid"`
	Vendor            string `json:"vendor"`
	Status            string `json:"status,omitempty"`
	Statement         string `json:"statement,omitempty"`
	VendorInformation string `json:"vendorinformation,omitempty"`
	VendorURLs        string `json:"vendorurls,omitempty"`
	Addendum          string `json:"addendum,omitempty"`
	DateNotified      string `json:"datenotified,omitempty"`
	DateResponded     string `json:"dateresponded,omitempty"`
	DateLastUpdated   string `json:"datelastupdated,omitempty"`
	Revision          int    `json:"revision"`
}

// sort puts the lists of n in a fixed order. The API serves them in the order
// the database returns its rows, which no request asks for and which an update
// of a row may change, so the file would otherwise change with no change to
// the data.
func (n *VulnerabilityNote) sort() {
	slices.SortFunc(n.Vuls, func(a, b NoteVulnerability) int {
		return cmp.Or(
			cmp.Compare(a.CaseIncrement, b.CaseIncrement),
			cmp.Compare(a.UID, b.UID),
			cmp.Compare(a.CVE, b.CVE),
			cmp.Compare(a.Note, b.Note),
			cmp.Compare(a.Description, b.Description),
			cmp.Compare(a.DateAdded, b.DateAdded),
			cmp.Compare(a.DateUpdated, b.DateUpdated),
		)
	})
	slices.SortFunc(n.Vendors, func(a, b Vendor) int {
		return cmp.Or(
			cmp.Compare(a.Vendor, b.Vendor),
			cmp.Compare(a.Note, b.Note),
			cmp.Compare(a.ContactDate, b.ContactDate),
			cmp.Compare(a.References, b.References),
			cmp.Compare(a.Statement, b.Statement),
			cmp.Compare(a.DateUpdated, b.DateUpdated),
			cmp.Compare(a.StatementDate, b.StatementDate),
			cmp.Compare(a.Addendum, b.Addendum),
		)
	})
	slices.SortFunc(n.VendorVuls, func(a, b VendorVulStatus) int {
		return cmp.Or(
			cmp.Compare(a.Vul, b.Vul),
			cmp.Compare(a.Vendor, b.Vendor),
			cmp.Compare(a.Status, b.Status),
			cmp.Compare(a.DateAdded, b.DateAdded),
			cmp.Compare(a.DateUpdated, b.DateUpdated),
			cmp.Compare(a.References, b.References),
			cmp.Compare(a.Statement, b.Statement),
		)
	})
	slices.SortFunc(n.VendorRecords, func(a, b VendorRecord) int {
		return cmp.Or(
			cmp.Compare(a.Vendor, b.Vendor),
			cmp.Compare(a.VendorRecordID, b.VendorRecordID),
			cmp.Compare(a.VUID, b.VUID),
			cmp.Compare(a.IDNumber, b.IDNumber),
			cmp.Compare(a.Status, b.Status),
			cmp.Compare(a.Statement, b.Statement),
			cmp.Compare(a.VendorInformation, b.VendorInformation),
			cmp.Compare(a.VendorURLs, b.VendorURLs),
			cmp.Compare(a.Addendum, b.Addendum),
			cmp.Compare(a.DateNotified, b.DateNotified),
			cmp.Compare(a.DateResponded, b.DateResponded),
			cmp.Compare(a.DateLastUpdated, b.DateLastUpdated),
			cmp.Compare(a.Revision, b.Revision),
		)
	})
}
