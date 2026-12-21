package json

import (
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"

	asaVersion "github.com/MaineK00n/go-cisco-version/asa"
	fmcVersion "github.com/MaineK00n/go-cisco-version/fmc"
	ftdVersion "github.com/MaineK00n/go-cisco-version/ftd"
	fxosVersion "github.com/MaineK00n/go-cisco-version/fxos"
	iosVersion "github.com/MaineK00n/go-cisco-version/ios"
	iosxeVersion "github.com/MaineK00n/go-cisco-version/ios-xe"
	iosxrVersion "github.com/MaineK00n/go-cisco-version/ios-xr"
	nxosVersion "github.com/MaineK00n/go-cisco-version/nx-os"
	wlcVersion "github.com/MaineK00n/go-cisco-version/wlc"
	"github.com/knqyf263/go-cpe/common"
	"github.com/knqyf263/go-cpe/naming"
	"github.com/pkg/errors"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	cweTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/cwe"
	detectionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	ccTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion"
	ccRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	referenceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/reference"
	severityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	repositoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource/repository"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls-data-update/pkg/extract/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/extract/util/filepath"
	utilgit "github.com/MaineK00n/vuls-data-update/pkg/extract/util/git"
	utiljson "github.com/MaineK00n/vuls-data-update/pkg/extract/util/json"
	utiltime "github.com/MaineK00n/vuls-data-update/pkg/extract/util/time"
	fetchTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/cisco/json"
)

type options struct {
	dir string
}

type Option interface {
	apply(*options)
}

type dirOption string

func (d dirOption) apply(opts *options) {
	opts.dir = string(d)
}

func WithDir(dir string) Option {
	return dirOption(dir)
}

func Extract(args string, opts ...Option) error {
	options := &options{
		dir: filepath.Join(util.CacheDir(), "extract", "cisco", "json"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Extract Cisco JSON")
	root, err := util.RawDir(args)
	if err != nil {
		return errors.Wrapf(err, "find raw dir of %s", args)
	}
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}

		if filepath.Ext(path) != ".json" {
			return nil
		}

		r := utiljson.NewJSONReader()
		var fetched fetchTypes.Advisory
		if err := r.Read(path, args, &fetched); err != nil {
			return errors.Wrapf(err, "read %s", path)
		}

		data, err := extract(fetched, r.Paths())
		if err != nil {
			return errors.Wrapf(err, "extract %s", path)
		}

		t := utiltime.Parse([]string{"2006-01-02T15:04:05"}, fetched.FirstPublished)
		if t == nil {
			return errors.Errorf("unexpected firstPublished format. expected: %q, actual: %q", "2006-01-02T15:04:05", fetched.FirstPublished)
		}

		p, err := utilfilepath.Join(options.dir, "data", fmt.Sprintf("%d", t.Year()), fmt.Sprintf("%s.json", data.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, data, true); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}

		return nil
	}); err != nil {
		return errors.Wrapf(err, "walk %s", root)
	}

	if err := util.Write(filepath.Join(options.dir, "datasource.json"), datasourceTypes.DataSource{
		ID:   sourceTypes.CiscoJSON,
		Name: new("Cisco Security Advisories: openVuln API"),
		Raw: func() []repositoryTypes.Repository {
			r, _ := utilgit.GetDataSourceRepository(args)
			if r == nil {
				return nil
			}
			return []repositoryTypes.Repository{*r}
		}(),
		Extracted: utilgit.GetExtractedRepository(options.dir),
	}, false); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "datasource.json"))
	}

	return nil
}

func extract(fetched fetchTypes.Advisory, raws []string) (dataTypes.Data, error) {
	if fetched.AdvisoryID == "" {
		return dataTypes.Data{}, errors.New("advisoryId is empty")
	}

	// Build vendor severity from SIR (Security Impact Rating)
	var ss []severityTypes.Severity
	if fetched.Sir != "NA" {
		ss = append(ss, severityTypes.Severity{
			Type:   severityTypes.SeverityTypeVendor,
			Source: "cisco.com",
			Vendor: &fetched.Sir,
		})
	}

	// Build CWE
	var cweIDs []string
	for _, c := range fetched.Cwe {
		if c == "NA" || slices.Contains(cweIDs, c) {
			continue
		}
		cweIDs = append(cweIDs, c)
	}
	var cwes []cweTypes.CWE
	if len(cweIDs) > 0 {
		cwes = []cweTypes.CWE{{
			Source: "cisco.com",
			CWE:    cweIDs,
		}}
	}

	// Build references from advisory URLs and bug IDs
	var refs []referenceTypes.Reference
	for _, u := range []string{fetched.PublicationURL, fetched.CsafURL, fetched.CvrfURL} {
		if u == "NA" {
			continue
		}
		refs = append(refs, referenceTypes.Reference{
			Source: "cisco.com",
			URL:    u,
		})
	}
	for _, b := range fetched.BugIDs {
		if b == "NA" {
			continue
		}
		refs = append(refs, referenceTypes.Reference{
			Source: "cisco.com",
			URL:    fmt.Sprintf("https://bst.cloudapps.cisco.com/bugsearch/bug/%s", b),
		})
	}

	// Build CPE-based detections from product names. Group the concrete
	// versioned CPEs by their product-family base CPE (part:vendor:product with
	// a wildcard version): one criterion per family, with the base as the
	// primary CPE and the concrete versions enumerated in CPEMatches.
	matchesByBase := make(map[string][]ccTypes.CPE, len(fetched.ProductNames))
	seen := make(map[string]struct{}, len(fetched.ProductNames))
	// Cisco lists some product names more than once (e.g. the bulk hardening
	// advisories), also differing only in surrounding spaces, so a name is
	// recorded in an unconverted criterion once, trimmed.
	seenUnconverted := make(map[string]struct{})
	var unconverted []criterionTypes.Criterion
	for _, p := range fetched.ProductNames {
		if p = strings.TrimSpace(p); p == "NA" || p == "" {
			continue
		}
		base, concrete, err := convertProductName(p)
		if err != nil {
			return dataTypes.Data{}, errors.Wrapf(err, "convert product name %q", p)
		}
		if concrete == "" {
			// A product family without a CPE mapping, a family named
			// without a version, or a version that does not parse gets an
			// unconverted criterion: it records the product as Cisco names
			// it and takes no part in detection. The placeholder of a
			// mapped family ("Base") gets none (see
			// placeholderProductVersion).
			if _, ok := seenUnconverted[p]; ok {
				continue
			}
			if c, ok := unconvertedCriterion(p, fetched.PublicationURL); ok {
				seenUnconverted[p] = struct{}{}
				unconverted = append(unconverted, c)
			}
			continue
		}
		if _, ok := seen[concrete]; ok {
			continue
		}
		seen[concrete] = struct{}{}
		matchesByBase[base] = append(matchesByBase[base], ccTypes.CPE(concrete))
	}
	criterions := make([]criterionTypes.Criterion, 0, len(matchesByBase)+len(unconverted))
	criterions = append(criterions, unconverted...)
	for base, matches := range matchesByBase {
		criterions = append(criterions, criterionTypes.Criterion{
			Type: criterionTypes.CriterionTypeCPE,
			CPE: &ccTypes.Criterion{
				Vulnerable: true,
				CPE:        ccTypes.CPE(base),
				CPEMatches: matches,
			},
		})
	}

	var segments []segmentTypes.Segment
	var detections []detectionTypes.Detection
	if len(criterions) > 0 {
		segments = []segmentTypes.Segment{{
			Ecosystem: ecosystemTypes.EcosystemTypeCPE,
		}}
		detections = []detectionTypes.Detection{{
			Ecosystem: ecosystemTypes.EcosystemTypeCPE,
			Conditions: []conditionTypes.Condition{{
				Criteria: criteriaTypes.Criteria{
					Operator:   criteriaTypes.CriteriaOperatorTypeOR,
					Criterions: criterions,
				},
			}},
		}}
	}

	// Build vulnerabilities from CVEs. Advisories without valid CVEs yield
	// advisory-only data (no vulnerability records are fabricated).
	var vulns []vulnerabilityTypes.Vulnerability
	for _, cve := range fetched.Cves {
		if cve == "NA" || slices.ContainsFunc(vulns, func(v vulnerabilityTypes.Vulnerability) bool {
			return v.Content.ID == vulnerabilityContentTypes.VulnerabilityID(cve)
		}) {
			continue
		}
		vulns = append(vulns, vulnerabilityTypes.Vulnerability{
			Content: vulnerabilityContentTypes.Content{
				ID: vulnerabilityContentTypes.VulnerabilityID(cve),
			},
			Segments: segments,
		})
	}

	return dataTypes.Data{
		ID: dataTypes.RootID(fetched.AdvisoryID),
		Advisories: []advisoryTypes.Advisory{{
			Content: advisoryContentTypes.Content{
				ID:          advisoryContentTypes.AdvisoryID(fetched.AdvisoryID),
				Title:       fetched.AdvisoryTitle,
				Description: fetched.Summary,
				Severity:    ss,
				CWE:         cwes,
				References:  refs,
				Published:   utiltime.Parse([]string{"2006-01-02T15:04:05"}, fetched.FirstPublished),
				Modified:    utiltime.Parse([]string{"2006-01-02T15:04:05"}, fetched.LastUpdated),
			},
			Segments: segments,
		}},
		Vulnerabilities: vulns,
		Detections:      detections,
		DataSource: sourceTypes.Source{
			ID:   sourceTypes.CiscoJSON,
			Raws: raws,
		},
	}, nil
}

type productConversion struct {
	prefix string
	// skips are the rests of a name, after prefix, that carry no version to
	// parse: the family alone (""), a variant ("for Firepower 1000/2100
	// Series") or a placeholderProductVersion. They give no concrete CPE, and
	// all but the placeholder get an unconverted criterion.
	skips []string
	cpe   string
	parse func(string) (string, error)
}

// parseASAVersion parses an ASA release, ignoring the release designators
// Cisco appends to legacy ASA releases in its bulk hardening advisories: "ED"
// (Early Deployment, a release-lifecycle label) and "SMP" (the
// symmetric-multiprocessing image line for the 5585-X class), alone or
// combined ("9.1.6.SMP.ED"). Neither is a version component — NVD and the
// Software Checker key the release as "9.1.6" — so they are stripped before
// parsing and the designated form binds to the same concrete CPE as the plain
// release. Only these trailing designators are removed, so any other letter
// suffix still fails to parse and surfaces as a hard error.
func parseASAVersion(s string) (string, error) {
	v, err := asaVersion.NewVersion(strings.TrimSuffix(strings.TrimSuffix(s, ".ED"), ".SMP"))
	if err != nil {
		return "", err
	}
	return v.String(), nil
}

// productConversions maps Cisco product name prefixes to CPE bases. Order
// matters: more specific prefixes (e.g. "Cisco IOS XE ...") must come before
// less specific ones (e.g. "Cisco IOS "). The table mirrors
// go-cve-dictionary's fetcher/cisco conversion, extended with the renamed
// "Cisco Secure Firewall ..." product names.
var productConversions = []productConversion{
	{
		prefix: "Cisco Adaptive Security Appliance (ASA) Software ",
		skips:  []string{"", placeholderProductVersion},
		cpe:    "cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*",
		parse:  parseASAVersion,
	},
	{
		prefix: "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software ",
		skips:  []string{"", placeholderProductVersion},
		cpe:    "cpe:2.3:o:cisco:adaptive_security_appliance_software:*:*:*:*:*:*:*:*",
		parse:  parseASAVersion,
	},
	{
		prefix: "Cisco Firepower Extensible Operating System (FXOS) ",
		skips:  []string{""},
		cpe:    "cpe:2.3:o:cisco:firepower_extensible_operating_system:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := fxosVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco Firepower Management Center ",
		skips:  []string{"", placeholderProductVersion},
		cpe:    "cpe:2.3:a:cisco:secure_firewall_management_center:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := fmcVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco Secure Firewall Management Center (FMC) ",
		skips:  []string{"", placeholderProductVersion},
		cpe:    "cpe:2.3:a:cisco:secure_firewall_management_center:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := fmcVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco Firepower Threat Defense Software ",
		skips:  []string{"", "for Firepower 1000/2100 Series"},
		cpe:    "cpe:2.3:a:cisco:firepower_threat_defense:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := ftdVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco Secure Firewall Threat Defense (FTD) Software ",
		skips:  []string{""},
		cpe:    "cpe:2.3:a:cisco:firepower_threat_defense:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := ftdVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco IOS XE Catalyst SD-WAN ",
		skips:  []string{""},
		cpe:    "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := iosxeVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco IOS XE SD-WAN Software ",
		skips:  []string{""},
		cpe:    "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := iosxeVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco IOS XE ROMMON Software ",
		skips:  []string{""},
		cpe:    "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := iosxeVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco IOS XE Software Bootloader (ROMMON) ",
		skips:  []string{""},
		cpe:    "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := iosxeVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco IOS XE Software ",
		skips:  []string{""},
		cpe:    "cpe:2.3:o:cisco:ios_xe:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := iosxeVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco IOS XR Software ",
		skips:  []string{"", placeholderProductVersion},
		cpe:    "cpe:2.3:o:cisco:ios_xr:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := iosxrVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco IOS ROMMON Software ",
		skips:  []string{""},
		cpe:    "cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := iosVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco IOS ",
		skips:  []string{""},
		cpe:    "cpe:2.3:o:cisco:ios:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := iosVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco NX-OS System Software in ACI Mode ",
		skips:  []string{""},
		cpe:    "cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := nxosVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco NX-OS Software ",
		skips:  []string{""},
		cpe:    "cpe:2.3:o:cisco:nx-os:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := nxosVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
	{
		prefix: "Cisco Wireless LAN Controller (WLC) ",
		skips:  []string{"", placeholderProductVersion},
		cpe:    "cpe:2.3:o:cisco:wireless_lan_controller_software:*:*:*:*:*:*:*:*",
		parse: func(s string) (string, error) {
			v, err := wlcVersion.NewVersion(s)
			if err != nil {
				return "", err
			}
			return v.String(), nil
		},
	},
}

// knownUnparseableProductNames lists product names whose version string the
// go-cisco-version parsers reject but which are known, accepted artifacts of
// the upstream data (a truncated version, a letter-suffixed build that the
// parser does not model, a misspelled family-level entry carrying no version
// at all, a package name or hotfix placeholder standing where a release
// should be). They give no concrete CPE, and an unconverted criterion records
// each as Cisco names it (see unconvertedCriterion). Any OTHER parse failure is
// treated as a hard error (see convertProductName) so that a newly introduced
// malformed pattern surfaces loudly instead of being dropped. A recurring,
// well-defined label that merely decorates a valid release belongs in the
// family's parser instead (see parseASAVersion), not here. A name is listed
// and looked up trimmed, as the prefixes are matched (see convertProductName).
var knownUnparseableProductNames = map[string]struct{}{
	"Cisco IOS XE Software .0":                   {}, // cisco-sa-20170201-cbr
	"Cisco IOS XE Software .1":                   {}, // cisco-sa-20170201-cbr
	"Cisco IOS XE Software (3)S":                 {}, // cisco-sa-hardening-iosxe-V8NMuMZJ
	"Cisco IOS XE Software (3)S1":                {}, // cisco-sa-hardening-iosxe-V8NMuMZJ
	"Cisco IOS XE Software (3)S2":                {}, // cisco-sa-hardening-iosxe-V8NMuMZJ
	"Cisco IOS XE Software (3)S2.1":              {}, // cisco-sa-hardening-iosxe-V8NMuMZJ
	"Cisco IOS XE Software 3)S":                  {}, // cisco-sa-hardening-iosxe-V8NMuMZJ
	"Cisco IOS XE Software (1.14)T":              {}, // cisco-sa-hardening-iosxe-V8NMuMZJ
	"Cisco IOS XG Software":                      {}, // cisco-sa-webui-dos-qdc7qx3 ("IOS XG" is an upstream typo; family-level entry with no version)
	"Cisco Wireless LAN Controller (WLC) 3.6.0E": {}, // cisco-sa-20181017-wlc-gui-privesc, cisco-sa-20160831-wlc-2, cisco-sa-20160831-wlc-1

	// cisco-sa-hardening-iosxr-qg64NcM: "k9sec" is the name of the IOS XR
	// security (crypto) package PIE (e.g. asr9k-k9sec-px.pie-5.1.1), so this
	// entry names a package of release 5.1.1 rather than a release. The plain
	// "5.1.1" sits three lines above it in the same advisory.
	"Cisco IOS XR Software 5.1.1.K9SEC": {},
	// cisco-sa-hardening-iosxr-qg64NcM: IOS XR releases are named X.Y.Z; the
	// taxonomy defines no fourth component and this is the only four-part IOS
	// XR name in the whole dataset, so "01" cannot be interpreted. The plain
	// "6.0.2" precedes it in the same advisory.
	"Cisco IOS XR Software 6.0.2.01": {},
	// cisco-sa-hardening-asaftdfmc-uvpPROhN: FTD hotfixes are identified by a
	// letter code ("Hotfix AB"); with none given this is a version-less
	// placeholder for "some hotfix of 6.2.1", which the same advisory also
	// lists as the plain "6.2.1". Not folded into "6.2.1" because a hotfix is
	// a fix applied on top of that release, not another name for it.
	"Cisco Secure Firewall Threat Defense (FTD) Software 6.2.1 Hotfix": {},
}

// wfnVersionEscaper escapes characters that are special in a CPE WFN version
// attribute so the exact version binds cleanly into the formatted string. It
// is immutable and safe for concurrent use, so it is shared across calls.
var wfnVersionEscaper = strings.NewReplacer(".", "\\.", "-", "\\-", "(", "\\(", ")", "\\)")

// vendorCPE is the CPE of every unconverted criterion: Cisco, with every other
// attribute but the part ANY. A CPE 2.3 part must be a, o or h to bind (go-cpe,
// cpecriterion), so it is "a". vuls2 looks a CPE criterion up by its part,
// vendor and product, so only a query for every Cisco application
// (cpe:2.3:a:cisco:*:...) reaches it (see unconvertedCriterion).
const vendorCPE = ccTypes.CPE("cpe:2.3:a:cisco:*:*:*:*:*:*:*:*:*")

// placeholderProductVersion is the rest of a product name, after the prefix of
// its productConversions entry, that stands for no product of its own:
// "Cisco IOS XR Software Base", for example. Cisco lists it only beside named
// releases of the same family (in the raw data of 2026-12-16, it is never an
// advisory's only name of its family), so a record of it would add nothing
// those releases do not say. Only a mapped family's prefix tells that the
// rest is a version: a name of an unmapped family that ends in "Base" (e.g.
// "Cisco Secure Email Base") is recorded like any other.
const placeholderProductVersion = "Base"

// unconvertedCriterion returns the unconverted criterion of a product name that
// convertProductName gives no concrete CPE for: a family without a CPE mapping
// (e.g. "Cisco Catalyst SD-WAN Manager 20.9.1"), a family named without a
// version (e.g. "Cisco IOS XR Software ", or "Cisco Firepower Threat Defense
// Software for Firepower 1000/2100 Series "), or a version of a mapped family
// that does not parse (knownUnparseableProductNames). ok is false for a blank
// name and for the placeholderProductVersion of a mapped family.
//
// Its CPE names the vendor only (vendorCPE), even for a mapped family: vuls
// v0.43.0 and earlier collect the part:vendor:product of every CPE criterion
// of a verified source as products the source has judged, and drop other
// sources' matches on them for the same CVE, so the family CPE here would
// suppress those matches. A reader that knows the unconverted range detects
// nothing with this criterion: vuls leaves it out since
// future-architect/vuls#2730, and cpecriterion's Accept takes no query on it.
// vuls v0.43.0 and earlier do not know that range, and accept on it the only
// query that reaches vendorCPE, one for every Cisco application, at Exact
// quality for version *. Description
// holds the product as Cisco names it, family included. It and the URL are
// trimmed, and a URL of "NA" is left out.
func unconvertedCriterion(name, url string) (criterionTypes.Criterion, bool) {
	if strings.TrimSpace(name) == "" {
		return criterionTypes.Criterion{}, false
	}
	n := strings.TrimSpace(name) + " "
	for _, c := range productConversions {
		if s, ok := strings.CutPrefix(n, c.prefix); ok {
			if strings.TrimSpace(s) == placeholderProductVersion {
				return criterionTypes.Criterion{}, false
			}
			break
		}
	}
	if url = strings.TrimSpace(url); url == "NA" {
		url = ""
	}
	return criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeCPE,
		CPE: &ccTypes.Criterion{
			Vulnerable: true,
			CPE:        vendorCPE,
			Range: &ccRangeTypes.Range{
				Type: ccRangeTypes.RangeTypeUnconverted,
				Published: &affectedTypes.Published{
					Description: strings.TrimSpace(name),
					URL:         url,
				},
			},
		},
	}, true
}

// convertProductName converts a Cisco product name to a pair of CPE 2.3
// formatted strings: base is the product family CPE with a wildcard version
// (part:vendor:product pinned, everything else "*"), and concrete is the same
// CPE with the exact version bound. Detections group by base (the primary CPE)
// and collect the concrete CPEs into CPEMatches.
//
// It returns ("", "", nil) for product names that carry no detectable version
// (the skips of their productConversions entry) or belong to product families
// without an established CPE mapping. A version that fails to parse returns an
// error unless the product name, trimmed, is in knownUnparseableProductNames,
// in which case it also returns ("", "", nil). The caller records each of
// these in an unconverted criterion (see unconvertedCriterion), except a
// placeholderProductVersion.
//
// A prefix ends in a space, and a name is matched trimmed and followed by one
// space, so a family named without a version reaches its own entry whether or
// not Cisco gives the trailing space ("Cisco IOS XR Software " or "Cisco IOS XR
// Software"), rather than the "Cisco IOS " catch-all, whose parse would fail.
func convertProductName(name string) (base, concrete string, err error) {
	n := strings.TrimSpace(name) + " "
	for _, c := range productConversions {
		s, ok := strings.CutPrefix(n, c.prefix)
		if !ok {
			continue
		}
		s = strings.TrimSpace(s)
		if slices.Contains(c.skips, s) {
			return "", "", nil
		}

		v, err := c.parse(s)
		if err != nil {
			if _, ok := knownUnparseableProductNames[strings.TrimSpace(name)]; ok {
				return "", "", nil
			}
			return "", "", errors.Wrapf(err, "parse version %q", s)
		}

		wfn, err := naming.UnbindFS(c.cpe)
		if err != nil {
			return "", "", errors.Wrapf(err, "unbind %q", c.cpe)
		}
		if err := wfn.Set(common.AttributeVersion, wfnVersionEscaper.Replace(strings.ToLower(v))); err != nil {
			return "", "", errors.Wrapf(err, "set version %q", v)
		}

		return c.cpe, naming.BindToFS(wfn), nil
	}
	return "", "", nil
}
