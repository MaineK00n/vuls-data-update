package cvrf

import (
	"encoding/json/v2"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/pkg/errors"

	defenderandroidversion "github.com/MaineK00n/go-microsoft-version/defender/android"
	defenderiosversion "github.com/MaineK00n/go-microsoft-version/defender/ios"
	defenderiotversion "github.com/MaineK00n/go-microsoft-version/defender/iot"
	defenderlinuxversion "github.com/MaineK00n/go-microsoft-version/defender/linux"
	defendermacversion "github.com/MaineK00n/go-microsoft-version/defender/mac"
	defendersiversion "github.com/MaineK00n/go-microsoft-version/defender/securityintelligence"
	defenderwindowsversion "github.com/MaineK00n/go-microsoft-version/defender/windows"
	dotnetcoreruntimeversion "github.com/MaineK00n/go-microsoft-version/dotnet/core/runtime"
	dotnetcoresdkversion "github.com/MaineK00n/go-microsoft-version/dotnet/core/sdk"
	edgeversion "github.com/MaineK00n/go-microsoft-version/edge"
	exchangeversion "github.com/MaineK00n/go-microsoft-version/exchange"
	officemacversion "github.com/MaineK00n/go-microsoft-version/office/mac"
	officewindowsversion "github.com/MaineK00n/go-microsoft-version/office/windows"
	sharepointversion "github.com/MaineK00n/go-microsoft-version/sharepoint"
	sqlserverversion "github.com/MaineK00n/go-microsoft-version/sqlserver"
	teamsandroidversion "github.com/MaineK00n/go-microsoft-version/teams/android"
	teamsclientversion "github.com/MaineK00n/go-microsoft-version/teams/client"
	teamsdesktopversion "github.com/MaineK00n/go-microsoft-version/teams/desktop"
	teamsiosversion "github.com/MaineK00n/go-microsoft-version/teams/ios"
	teamsmacversion "github.com/MaineK00n/go-microsoft-version/teams/mac"
	visualstudioversion "github.com/MaineK00n/go-microsoft-version/visualstudio"
	vscodeversion "github.com/MaineK00n/go-microsoft-version/vscode"
	windowsversion "github.com/MaineK00n/go-microsoft-version/windows"

	microsoftutil "github.com/MaineK00n/vuls-data-update/pkg/extract/microsoft/util"
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	cweTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/cwe"
	detectionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	kbcTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/kbcriterion"
	vcTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	rangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	criterionpackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	binaryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/binary"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	referenceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/reference"
	remediationTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/remediation"
	severityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity"
	cvssv30Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v30"
	cvssv31Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v31"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	repositoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource/repository"
	microsoftkbTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb"
	microsoftkbSupersededByTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb/supersededby"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls-data-update/pkg/extract/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/extract/util/filepath"
	utilgit "github.com/MaineK00n/vuls-data-update/pkg/extract/util/git"
	utiljson "github.com/MaineK00n/vuls-data-update/pkg/extract/util/json"
	utiltime "github.com/MaineK00n/vuls-data-update/pkg/extract/util/time"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/cvrf"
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

type extractor struct {
	inputDir  string
	r         *utiljson.JSONReader
	overrides *overrideUsage
	// edgeRecords holds, per CVE ID, one map per document that lists the CVE:
	// the kind of record that the document gives each Edge browser product it
	// lists, none for a document that lists none (see recordEdgeFixedBuilds).
	// The documents of one extraction share it.
	edgeRecords map[string][]map[string]edgeFixedBuildKind
}

func Extract(args string, opts ...Option) error {
	options := &options{
		dir: filepath.Join(util.CacheDir(), "extract", "microsoft", "cvrf"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Extract Microsoft CVRF")
	var missingFixedBuilds []string
	edgeRecords := make(map[string][]map[string]edgeFixedBuildKind)
	usage := newOverrideUsage()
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

		e := extractor{
			inputDir:    args,
			r:           utiljson.NewJSONReader(),
			overrides:   usage,
			edgeRecords: edgeRecords,
		}

		var c cvrf.CVRF
		if err := e.r.Read(path, e.inputDir, &c); err != nil {
			return errors.Wrapf(err, "read %s", path)
		}

		if len(c.Vulnerability) == 0 {
			return nil
		}

		datas, kbs, missing, err := e.extract(c)
		if err != nil {
			return errors.Wrapf(err, "extract %s", path)
		}
		missingFixedBuilds = append(missingFixedBuilds, missing...)

		for _, data := range datas {
			var dir string
			switch {
			case strings.HasPrefix(string(data.ID), "CVE-"):
				splitted, err := util.Split(string(data.ID), "-", "-")
				if err != nil {
					return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", data.ID)
				}
				if _, err := time.Parse("2006", splitted[1]); err != nil {
					return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", data.ID)
				}
				dir = filepath.Join("CVE", splitted[1])
			case strings.HasPrefix(string(data.ID), "ADV"):
				if len(data.ID) < 5 {
					return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "ADVyy\\d{4,}", data.ID)
				}
				yy := string(data.ID)[3:5]
				t, err := time.Parse("06", yy)
				if err != nil {
					return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "ADVyy\\d{4,}", data.ID)
				}
				dir = filepath.Join("ADV", fmt.Sprintf("%d", t.Year()))
			default:
				return errors.Errorf("unexpected ID format. expected: %q, actual: %q", []string{"CVE-yyyy-\\d{4,}", "ADVyy\\d{4,}"}, data.ID)
			}

			p, err := utilfilepath.Join(options.dir, "data", dir, fmt.Sprintf("%s.json", data.ID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if err := util.Write(p, data, true); err != nil {
				return errors.Wrapf(err, "write %s", p)
			}
		}

		for _, kb := range kbs {
			if kb.KBID == "" {
				continue
			}

			if len(kb.KBID) <= 3 {
				return errors.Errorf("unexpected KBID format. expected: len > 3, actual: %q", kb.KBID)
			}

			filename, err := utilfilepath.Join(options.dir, "microsoftkb", fmt.Sprintf("%sxxx", kb.KBID[:len(kb.KBID)-3]), fmt.Sprintf("%s.json", kb.KBID))
			if err != nil {
				return errors.Wrap(err, "join")
			}

			if _, err := os.Stat(filename); err == nil {
				if err := func() error {
					f, err := os.Open(filename)
					if err != nil {
						return errors.Wrapf(err, "open %s", filename)
					}
					defer f.Close()

					var base microsoftkbTypes.KB
					if err := json.UnmarshalRead(f, &base); err != nil {
						return errors.Wrapf(err, "unmarshal %s", filename)
					}

					kb.Merge(base)

					return nil
				}(); err != nil {
					return errors.Wrapf(err, "merge %s", filename)
				}
			}

			if err := util.Write(filename, kb, true); err != nil {
				return errors.Wrapf(err, "write %s", filename)
			}
		}

		return nil
	}); err != nil {
		return errors.Wrapf(err, "walk %s", root)
	}

	if len(missingFixedBuilds) > 0 {
		slices.Sort(missingFixedBuilds)
		return errors.Errorf("no Vendor Fix for the Edge browser products of %q, please add an overrideFixedBuild from \"\" to cvrfOverrides (or an overrideNoFixedBuild from \"\" to register the product as unfixed)", slices.Compact(missingFixedBuilds))
	}

	// A CVE that several documents list is written once per document, and
	// the record written last is kept, as the walk order of the documents
	// falls. The documents must agree on the record of each Edge browser
	// product of the CVE (see mixedEdgeRecords), or the record kept would
	// replace what another detects. Overrides apply to every document of the
	// CVE, so an overrideFixedBuild from the FixedBuild each lists gives them
	// all the same build, and an overrideAddVendorFix of a KB and that build
	// the same KB, which a document listing it already keeps as it is. The
	// added fix needs a fix that yields a criterion beside it (see
	// addVendorFixes), which a fix kept unconverted is not until the
	// overrideFixedBuild gives it the build.
	if mixed := mixedEdgeRecords(edgeRecords); len(mixed) > 0 {
		return errors.Errorf("unexpected Edge fixed builds across documents. expected: one kind of record (neither, or comparable, kb and unfixed, joined with + as the record gives them) per product in every document that lists the CVE, which lists each product that another document detects (else: unlisted), actual: %q, please check the documents: list a product where a document omits it with an overrideAddProduct, and give the documents of a product the same fixed build with an overrideFixedBuild from the FixedBuild each lists (\"\" for none), and the same KB with an overrideAddVendorFix of its KB ID and that fixed build; where a document requires no customer action, drop the fixed builds of the others with an overrideNoFixedBuild from the FixedBuild each lists instead, which leaves a KB they give detecting; where the product has no fixed build to give (an overrideAddProduct needs one), only an overrideExcludeVulnerability settles it", mixed)
	}

	if unused := usage.unused(); len(unused) > 0 {
		return errUnusedOverrides(unused)
	}

	if err := util.Write(filepath.Join(options.dir, "datasource.json"), datasourceTypes.DataSource{
		ID:   sourceTypes.MicrosoftCVRF,
		Name: func() *string { s := "Microsoft CVRF"; return &s }(),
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

func (e extractor) extract(c cvrf.CVRF) ([]dataTypes.Data, []microsoftkbTypes.KB, []string, error) {
	var missingFixedBuilds []string
	docProducts := collectProducts(c.ProductTree)

	var datas []dataTypes.Data
	kbm := make(map[string]microsoftkbTypes.KB)

	for _, v := range c.Vulnerability {
		if e.overrides.excluded(v.CVE) {
			continue
		}
		var description string
		for _, note := range v.Notes.Note {
			if note.Type == "Description" && strings.TrimSpace(note.Text) != "" {
				description = strings.TrimSpace(note.Text)
				break
			}
		}

		o := applyOverrides(v, docProducts, e.overrides)

		productInfoMap, err := buildProductInfoMap(o.v)
		if err != nil {
			return nil, nil, nil, errors.Wrapf(err, "build product info map for %s", v.CVE)
		}

		var advisories []advisoryTypes.Advisory
		var vulns []vulnerabilityTypes.Vulnerability

		switch {
		case strings.HasPrefix(v.CVE, "CVE-"):
			vulns, err = buildVulnerabilities(o.v, c, o.products, productInfoMap, description)
			if err != nil {
				return nil, nil, nil, errors.Wrapf(err, "build vulnerabilities for %s", v.CVE)
			}
		case strings.HasPrefix(v.CVE, "ADV"):
			advisories, err = buildAdvisories(o.v, c, o.products, productInfoMap, description)
			if err != nil {
				return nil, nil, nil, errors.Wrapf(err, "build advisories for %s", v.CVE)
			}
		default:
			return nil, nil, nil, errors.Errorf("unexpected ID prefix. expected: %q, actual: %q", []string{"CVE-", "ADV"}, v.CVE)
		}

		conditionsByEcosystem, missing, err := buildDetections(o)
		if err != nil {
			return nil, nil, nil, errors.Wrapf(err, "build detections for %s", v.CVE)
		}
		missingFixedBuilds = append(missingFixedBuilds, missing...)
		e.recordEdgeFixedBuilds(o, conditionsByEcosystem[ecosystemTypes.EcosystemTypeMicrosoft])

		if err := e.collectKBs(o, kbm); err != nil {
			return nil, nil, nil, errors.Wrapf(err, "collect KBs for %s", v.CVE)
		}

		datas = append(datas, dataTypes.Data{
			ID:              dataTypes.RootID(v.CVE),
			Advisories:      advisories,
			Vulnerabilities: vulns,
			Detections: func() []detectionTypes.Detection {
				if len(conditionsByEcosystem) == 0 {
					return nil
				}
				ds := make([]detectionTypes.Detection, 0, len(conditionsByEcosystem))
				for eco, conds := range conditionsByEcosystem {
					ds = append(ds, detectionTypes.Detection{
						Ecosystem:  eco,
						Conditions: conds,
					})
				}
				return ds
			}(),
			DataSource: sourceTypes.Source{
				ID:   sourceTypes.MicrosoftCVRF,
				Raws: e.r.Paths(),
			},
		})
	}

	kbs := slices.Collect(maps.Values(kbm))
	microsoftutil.DeriveSupersedes(kbs)
	return datas, kbs, missingFixedBuilds, nil
}

func collectProducts(pt cvrf.ProductTree) map[string]string {
	m := make(map[string]string)
	for _, p := range pt.FullProductName {
		m[p.ProductID] = p.Text
	}
	collectBranch(pt.Branch, m)
	return m
}

func collectBranch(b cvrf.Branch, m map[string]string) {
	for _, p := range b.FullProductName {
		m[p.ProductID] = p.Text
	}
	for _, child := range b.Branch {
		collectBranch(child, m)
	}
}

type productInfo struct {
	status         string
	severity       string
	impact         string
	exploitStatus  string
	exploitability string
	cvss           *severityTypes.Severity
	mitigations    []remediationTypes.Remediation
	workarounds    []remediationTypes.Remediation
}

func buildProductInfoMap(v cvrf.Vulnerability) (map[string]productInfo, error) {
	productInfoMap := make(map[string]productInfo)
	for _, pid := range v.ProductStatuses.Status.ProductID {
		pi := productInfoMap[pid]
		pi.status = v.ProductStatuses.Status.Type
		productInfoMap[pid] = pi
	}
	var exploitability string
	for _, t := range v.Threats.Threat {
		if t.Description == "" {
			continue
		}
		pi := productInfoMap[t.ProductID]
		switch t.Type {
		case "Severity":
			pi.severity = t.Description
		case "Impact":
			pi.impact = t.Description
		case "Exploit Status":
			// Newer CVRF documents attach the MSRC exploitability assessment
			// ("Publicly Disclosed:...;Exploited:...;...") as an advisory-level
			// "Exploit Status" threat with no ProductID; it applies to the whole
			// CVE and is set on every product after the loop. The older
			// per-product form (with a ProductID) is stored on that product.
			if t.ProductID == "" {
				exploitability = t.Description
			} else {
				pi.exploitStatus = t.Description
			}
		default:
			return nil, errors.Errorf("unexpected threat type. expected: %q, actual: %q", []string{"Severity", "Impact", "Exploit Status"}, t.Type)
		}
		// Advisory-level threats (no ProductID) carry no per-product state to
		// persist; the exploitability captured above is applied to all products
		// below.
		if t.ProductID != "" {
			productInfoMap[t.ProductID] = pi
		}
	}
	if exploitability != "" {
		for pid, pi := range productInfoMap {
			pi.exploitability = exploitability
			productInfoMap[pid] = pi
		}
	}
	for _, s := range v.CVSSScoreSets.ScoreSet {
		if s.Vector == "" || s.ProductID == "" {
			continue
		}
		pi := productInfoMap[s.ProductID]
		switch {
		case strings.HasPrefix(s.Vector, "CVSS:3.0/"):
			cvss, err := cvssv30Types.Parse(s.Vector)
			if err != nil {
				return nil, errors.Wrapf(err, "parse CVSS v3.0 vector %q for %s", s.Vector, v.CVE)
			}
			pi.cvss = &severityTypes.Severity{
				Type:    severityTypes.SeverityTypeCVSSv30,
				Source:  "secure@microsoft.com",
				CVSSv30: cvss,
			}
		case strings.HasPrefix(s.Vector, "CVSS:3.1/"):
			cvss, err := cvssv31Types.Parse(s.Vector)
			if err != nil {
				return nil, errors.Wrapf(err, "parse CVSS v3.1 vector %q for %s", s.Vector, v.CVE)
			}
			pi.cvss = &severityTypes.Severity{
				Type:    severityTypes.SeverityTypeCVSSv31,
				Source:  "secure@microsoft.com",
				CVSSv31: cvss,
			}
		default:
			return nil, errors.Errorf("unexpected CVSS vector format. expected: %q, actual: %q", []string{"CVSS:3.0/*", "CVSS:3.1/*"}, s.Vector)
		}
		productInfoMap[s.ProductID] = pi
	}
	for _, r := range v.Remediations.Remediation {
		if r.Description == "" {
			continue
		}
		productIDs := r.ProductID
		if len(productIDs) == 0 {
			// An empty ProductID means the remediation applies to all products in the advisory.
			productIDs = v.ProductStatuses.Status.ProductID
		}
		rem := remediationTypes.Remediation{
			Source:      "secure@microsoft.com",
			Description: r.Description,
		}
		switch r.Type {
		case "Mitigation":
			for _, pid := range productIDs {
				pi := productInfoMap[pid]
				pi.mitigations = append(pi.mitigations, rem)
				productInfoMap[pid] = pi
			}
		case "Workaround":
			for _, pid := range productIDs {
				pi := productInfoMap[pid]
				pi.workarounds = append(pi.workarounds, rem)
				productInfoMap[pid] = pi
			}
		default:
		}
	}
	return productInfoMap, nil
}

func buildVulnerabilities(v cvrf.Vulnerability, c cvrf.CVRF, products map[string]string, productInfoMap map[string]productInfo, description string) ([]vulnerabilityTypes.Vulnerability, error) {
	cwes := buildCWEs(v)
	refs := buildReferences(v.CVE)
	published := utiltime.Parse([]string{"2006-01-02T15:04:05Z", "2006-01-02T15:04:05"}, c.DocumentTracking.InitialReleaseDate)
	modified := utiltime.Parse([]string{"2006-01-02T15:04:05Z", "2006-01-02T15:04:05"}, c.DocumentTracking.CurrentReleaseDate)

	var vulns []vulnerabilityTypes.Vulnerability
	for _, pid := range v.ProductStatuses.Status.ProductID {
		pi := productInfoMap[pid]
		if pi.status != "Known Affected" {
			return nil, errors.Errorf("unexpected product status type. expected: %q, actual: %q, product: %q, id: %q", "Known Affected", pi.status, pid, v.CVE)
		}

		productName, ok := products[pid]
		if !ok {
			return nil, errors.Errorf("product ID %q not found in product tree for %s", pid, v.CVE)
		}

		if isCBLMarinerOrAzureLinux(productName) {
			continue
		}

		vc := vulnerabilityContentTypes.Content{
			ID:          vulnerabilityContentTypes.VulnerabilityID(v.CVE),
			Title:       v.Title,
			Description: description,
			Severity:    buildSeverities(pi),
			CWE:         cwes,
			Mitigations: pi.mitigations,
			Workarounds: pi.workarounds,
			References:  refs,
			Published:   published,
			Modified:    modified,
			Optional:    buildOptional(pi),
		}
		vulns = appendOrMergeSegment(vulns,
			vulnerabilityTypes.Vulnerability{
				Content:  vc,
				Segments: []segmentTypes.Segment{{Ecosystem: ecosystemTypes.EcosystemTypeMicrosoft, Tag: segmentTypes.DetectionTag(productName)}},
			},
			func(item vulnerabilityTypes.Vulnerability) int {
				return vulnerabilityContentTypes.Compare(item.Content, vc)
			},
			func(item *vulnerabilityTypes.Vulnerability) *[]segmentTypes.Segment { return &item.Segments },
		)
	}

	// If all products were CBL-Mariner/Azure Linux, emit product-independent metadata.
	if len(vulns) == 0 {
		vulns = append(vulns, vulnerabilityTypes.Vulnerability{
			Content: vulnerabilityContentTypes.Content{
				ID:          vulnerabilityContentTypes.VulnerabilityID(v.CVE),
				Title:       v.Title,
				Description: description,
				CWE:         cwes,
				References:  refs,
				Published:   published,
				Modified:    modified,
				// The exploitability assessment is advisory-scoped (a product-less
				// "Exploit Status" threat), so surface it even when the CVE produces
				// no per-product entry — otherwise it would be dropped, including for
				// CVEs with no affected products at all. Read it straight from the
				// threats so it survives an empty productInfoMap; the per-product
				// impact / exploit_status do not apply here.
				Optional: func() map[string]any {
					for _, t := range v.Threats.Threat {
						if t.Type == "Exploit Status" && t.ProductID == "" && t.Description != "" {
							return map[string]any{"exploitability": t.Description}
						}
					}
					return nil
				}(),
			},
		})
	}

	return vulns, nil
}

func buildAdvisories(v cvrf.Vulnerability, c cvrf.CVRF, products map[string]string, productInfoMap map[string]productInfo, description string) ([]advisoryTypes.Advisory, error) {
	cwes := buildCWEs(v)
	refs := buildReferences(v.CVE)
	published := utiltime.Parse([]string{"2006-01-02T15:04:05Z", "2006-01-02T15:04:05"}, c.DocumentTracking.InitialReleaseDate)
	modified := utiltime.Parse([]string{"2006-01-02T15:04:05Z", "2006-01-02T15:04:05"}, c.DocumentTracking.CurrentReleaseDate)

	var advisories []advisoryTypes.Advisory
	for _, pid := range v.ProductStatuses.Status.ProductID {
		pi := productInfoMap[pid]
		if pi.status != "Known Affected" {
			return nil, errors.Errorf("unexpected product status type. expected: %q, actual: %q, product: %q, id: %q", "Known Affected", pi.status, pid, v.CVE)
		}

		productName, ok := products[pid]
		if !ok {
			return nil, errors.Errorf("product ID %q not found in product tree for %s", pid, v.CVE)
		}

		if isCBLMarinerOrAzureLinux(productName) {
			continue
		}

		ac := advisoryContentTypes.Content{
			ID:          advisoryContentTypes.AdvisoryID(v.CVE),
			Title:       v.Title,
			Description: description,
			Severity:    buildSeverities(pi),
			CWE:         cwes,
			Mitigations: pi.mitigations,
			Workarounds: pi.workarounds,
			References:  refs,
			Published:   published,
			Modified:    modified,
			Optional:    buildOptional(pi),
		}
		advisories = appendOrMergeSegment(advisories,
			advisoryTypes.Advisory{
				Content:  ac,
				Segments: []segmentTypes.Segment{{Ecosystem: ecosystemTypes.EcosystemTypeMicrosoft, Tag: segmentTypes.DetectionTag(productName)}},
			},
			func(item advisoryTypes.Advisory) int {
				return advisoryContentTypes.Compare(item.Content, ac)
			},
			func(item *advisoryTypes.Advisory) *[]segmentTypes.Segment { return &item.Segments },
		)
	}

	// If all products were CBL-Mariner/Azure Linux, emit product-independent metadata.
	if len(advisories) == 0 {
		advisories = append(advisories, advisoryTypes.Advisory{
			Content: advisoryContentTypes.Content{
				ID:          advisoryContentTypes.AdvisoryID(v.CVE),
				Title:       v.Title,
				Description: description,
				CWE:         cwes,
				References:  refs,
				Published:   published,
				Modified:    modified,
				// Advisory-scoped exploitability survives even with no per-product
				// entry (see buildVulnerabilities); per-product fields do not apply.
				Optional: func() map[string]any {
					for _, t := range v.Threats.Threat {
						if t.Type == "Exploit Status" && t.ProductID == "" && t.Description != "" {
							return map[string]any{"exploitability": t.Description}
						}
					}
					return nil
				}(),
			},
		})
	}

	return advisories, nil
}

func buildCWEs(v cvrf.Vulnerability) []cweTypes.CWE {
	if v.CWE == nil || v.CWE.ID == "" {
		return nil
	}
	return []cweTypes.CWE{{
		Source: "secure@microsoft.com",
		CWE:    []string{v.CWE.ID},
	}}
}

func buildReferences(id string) []referenceTypes.Reference {
	return []referenceTypes.Reference{{
		Source: "secure@microsoft.com",
		URL:    fmt.Sprintf("https://msrc.microsoft.com/update-guide/vulnerability/%s", id),
	}}
}

func buildSeverities(pi productInfo) []severityTypes.Severity {
	var sevs []severityTypes.Severity
	if pi.severity != "" {
		sevs = append(sevs, severityTypes.Severity{
			Type:   severityTypes.SeverityTypeVendor,
			Source: "secure@microsoft.com",
			Vendor: &pi.severity,
		})
	}
	if pi.cvss != nil {
		sevs = append(sevs, *pi.cvss)
	}
	return sevs
}

func buildOptional(pi productInfo) map[string]any {
	m := make(map[string]any)
	if pi.impact != "" {
		m["impact"] = pi.impact
	}
	if pi.exploitStatus != "" {
		m["exploit_status"] = pi.exploitStatus
	}
	if pi.exploitability != "" {
		m["exploitability"] = pi.exploitability
	}
	if len(m) == 0 {
		return nil
	}
	return m
}

// appendOrMergeSegment appends newItem, or — when an existing item compares
// equal (compare returns 0) — unions newItem's Segments into it and keeps the
// existing item's Content as-is.
//
// Note that vulnerabilityContentTypes.Compare / advisoryContentTypes.Compare
// deliberately ignore Content.Optional, so two items differing only in Optional
// compare equal and the incoming item's Optional is dropped on merge. This is
// safe for the "exploitability" carry only because every path that builds
// Content for a given CVE derives the same value: the per-product path via
// pi.exploitability (broadcast across products in buildProductInfoMap) and the
// missing-product override / product-independent fallback paths by reading the
// product-less "Exploit Status" threat directly. If those reads are ever
// allowed to diverge — or another advisory-scoped Optional key is added with
// different values per path — the differing value would be lost here silently.
func appendOrMergeSegment[T any](
	items []T,
	newItem T,
	compare func(T) int,
	getSegments func(*T) *[]segmentTypes.Segment,
) []T {
	for i := range items {
		if compare(items[i]) == 0 {
			dst := getSegments(&items[i])
			for _, seg := range *getSegments(&newItem) {
				if !slices.ContainsFunc(*dst, func(s segmentTypes.Segment) bool {
					return segmentTypes.Compare(s, seg) == 0
				}) {
					*dst = append(*dst, seg)
				}
			}
			return items
		}
	}
	return append(items, newItem)
}

func buildDetections(o overriddenVulnerability) (map[ecosystemTypes.Ecosystem][]conditionTypes.Condition, []string, error) {
	v, products := o.v, o.products
	conditionsByEcosystem := make(map[ecosystemTypes.Ecosystem][]conditionTypes.Condition)
	var missingFixedBuilds []string

	// An entry that requires no customer action (e.g. a cloud service CVE,
	// "This vulnerability has already been fully mitigated by Microsoft. There
	// is no action for users of this service to take.") has nothing a host can
	// lack. Its products mostly have no Vendor Fix, and the ProductStatuses
	// fallback below would register each as unfixed for good, reporting every
	// host with a product of the same name (e.g. the Teams client for a Teams
	// service CVE). Each product gets an unconverted criterion instead, which
	// detects nothing: the fix of a Vendor Fix as published, or, for a product
	// without one, the note itself (see noCustomerActionDescription).
	//
	// A Vendor Fix of such an entry is accepted only while it yields no
	// criterion, e.g. CVE-2026-119990 (Azure Open AI) lists a Vendor Fix with
	// the Description "Release Notes" and the service build
	// "hyena-infra-build-official/20260923.14". One that names a KB or a
	// comparable fixed build contradicts the note and fails the extraction.
	required, err := customerActionRequired(v)
	if err != nil {
		return nil, nil, errors.Wrapf(err, "customer action required for %s", v.CVE)
	}
	if !required {
		if err := appendNoCustomerActionConditions(conditionsByEcosystem, o); err != nil {
			return nil, nil, errors.Wrapf(err, "append conditions for %s, which requires no customer action", v.CVE)
		}
		return conditionsByEcosystem, nil, nil
	}

	// Track which product IDs are covered by Vendor Fix remediations.
	coveredProductIDs := make(map[string]struct{})
	// Track their names too: a Vendor Fix also covers other IDs of the same
	// product (see the ProductStatuses fallback below).
	coveredProductNames := make(map[string]struct{})

	// Vendor Fix criteria are collected per detection tag first and emitted
	// after all remediations are seen, because a tag offering a hotpatch
	// needs every fix of the tag to build its version gates.
	var tags []segmentTypes.DetectionTag
	fixesByTag := make(map[segmentTypes.DetectionTag][]vendorFix)
	excludedTags := make(map[segmentTypes.DetectionTag][]string)
	// Unconverted criteria preserve published fixes with no usable criterion
	// and FixedBuilds that could not be converted even when a KB is usable.
	unconvertedByTag := make(map[segmentTypes.DetectionTag][]criterionTypes.Criterion)
	// bareFixesByTag holds, per detection tag, each Vendor Fix kept
	// unconverted for giving neither a KB nor a fixed build: the KBs of the
	// other fixes cannot stand in for it (see appendVendorFixConditions).
	bareFixesByTag := make(map[segmentTypes.DetectionTag][]bareFix)

	for ri, r := range v.Remediations.Remediation {
		switch r.Type {
		case "Vendor Fix":
			for _, pid := range r.ProductID {
				productName, ok := products[pid]
				if !ok {
					return nil, nil, errors.Errorf("product ID %q not found in product tree for %s", pid, v.CVE)
				}

				if isCBLMarinerOrAzureLinux(productName) {
					continue
				}

				// Mark the product as covered so that the ProductStatuses fallback
				// does not register it as unfixed: the product is fixed, even when
				// the Vendor Fix carries neither a KB ID nor a usable FixedBuild
				// (e.g. "Click to Run", or a FixedBuild that does not convert),
				// which an unconverted criterion records below.
				coveredProductIDs[pid] = struct{}{}
				coveredProductNames[vendorFixCoverageName(productName)] = struct{}{}

				tag := segmentTypes.DetectionTag(productName)
				criterionProductName := o.vendorFixProductName(ri, productName)

				if o.vendorFixExcluded(productName, r.Description) {
					excludedTags[tag] = append(excludedTags[tag], r.Description)
					continue
				}

				kbCriterion := buildKBCriterion(criterionProductName, r.Description)
				fixedBuildCriterion, err := buildFixedBuildCriterion(v.CVE, criterionProductName, r.FixedBuild)
				var conversionErr *fixedBuildConversionError
				if err != nil && (r.FixedBuild != o.listedFixedBuild(ri) || !errors.As(err, &conversionErr)) {
					return nil, nil, errors.Wrap(err, "build fixed build criterion")
				}

				if conversionErr != nil {
					// An overrideNoFixedBuild empties the FixedBuild, which
					// then converts to nothing without an error, so a fix it
					// acknowledges never reaches here. An Edge browser
					// product's fix is kept so too: Extract fails when another
					// document detects the product (see mixedEdgeRecords).
					slog.Warn("could not convert CVRF FixedBuild", slog.Any("err", conversionErr))
					unconvertedByTag[tag] = append(unconvertedByTag[tag], *newUnconvertedCriterion(criterionProductName, o.listedFixedBuild(ri), r.Description, unconvertedVendorFixURL(v, products, criterionProductName, r.URL)))
				}

				if kbCriterion == nil && fixedBuildCriterion == nil && conversionErr == nil {
					// The covered mark above suppresses the ProductStatuses
					// unfixed fallback, so a Vendor Fix that yields no criterion
					// would leave the CVE silently undetectable on the product.
					// The fix is kept as published in an unconverted criterion,
					// unless an overrideNoFixedBuild drops it.
					if _, ok := o.noFixedBuild[ri]; ok {
						continue
					}
					// The Edge release notes give the fixed builds of the Edge
					// browser products, and CVRF has shipped them without one
					// (e.g. the 2026-Jul document, 79 Chromium CVEs), which an
					// overrideFixedBuild can restore. Extract fails when another
					// document detects the product, or an Edge browser product
					// that this document does not list, with a record that
					// this one would replace (see mixedEdgeRecords).
					if isEdgeBrowserProduct(criterionProductName) {
						slog.Warn("Edge Vendor Fix has no usable FixedBuild or KB",
							slog.String("cve", v.CVE), slog.String("product", criterionProductName))
					}
					bareFixesByTag[tag] = append(bareFixesByTag[tag], bareFix{listedFixedBuild: o.listedFixedBuild(ri), hotpatch: isHotpatchSubType(r.SubType)})
					uc, err := buildUnconvertedCriterion(v.CVE, criterionProductName, r.FixedBuild, o.listedFixedBuild(ri), r.Description, unconvertedVendorFixURL(v, products, criterionProductName, r.URL))
					if err != nil {
						return nil, nil, errors.Wrap(err, "build unconverted criterion")
					}
					if uc != nil {
						// appendConditions drops the duplicates
						unconvertedByTag[tag] = append(unconvertedByTag[tag], *uc)
					}
					continue
				}

				f := vendorFix{
					hotpatch:      isHotpatchSubType(r.SubType),
					version:       fixedBuildCriterion,
					conversionErr: conversionErr,
				}
				if kbCriterion != nil {
					f.kbs = append(f.kbs, *kbCriterion)
				}
				if twinKBID, ok := kbCumulativeTwins[[2]string{criterionProductName, r.Description}]; ok {
					f.kbs = append(f.kbs, *buildKBCriterion(criterionProductName, twinKBID))
				}
				if _, ok := fixesByTag[tag]; !ok {
					tags = append(tags, tag)
				}
				fixesByTag[tag] = append(fixesByTag[tag], f)
			}
		case "Release Notes", "Known Issue", "Mitigation", "Workaround":
		default:
			return nil, nil, errors.Errorf("unexpected remediation type. expected: %q, actual: %q", []string{"Vendor Fix", "Release Notes", "Known Issue", "Mitigation", "Workaround"}, r.Type)
		}
	}

	tags, addedKBIDs, err := addVendorFixes(o, tags, excludedTags, fixesByTag)
	if err != nil {
		return nil, nil, errors.Wrap(err, "add vendor fixes")
	}

	for _, tag := range slices.Sorted(maps.Keys(excludedTags)) {
		if slices.ContainsFunc(fixesByTag[tag], vendorFix.hasCriterion) {
			continue
		}
		// No usable Vendor Fix remains for the product. The ProductStatuses
		// fallback skips it because a Vendor Fix covers it, so the CVE would
		// become silently undetectable on it, unless each excluded fix was
		// moved by an overrideAddVendorFix to another product of the same name
		// after microsoftutil.NormalizeProductName.
		product := microsoftutil.NormalizeProductName(string(tag))
		if !slices.ContainsFunc(excludedTags[tag], func(kbID string) bool {
			_, ok := addedKBIDs[[2]string{product, kbID}]
			return !ok
		}) {
			continue
		}
		return nil, nil, errors.Errorf("unexpected overrideExcludeVendorFix for %s (%s). expected: at least one Vendor Fix kept with a KB or a comparable fixed build, or each excluded KB moved by an overrideAddVendorFix to a product of the same name after microsoftutil.NormalizeProductName, actual: none (each excluded, or kept without either)", v.CVE, tag)
	}

	for _, tag := range tags {
		if slices.ContainsFunc(fixesByTag[tag], func(f vendorFix) bool { return !f.hotpatch }) {
			continue
		}
		// A hotpatch is otherwise listed beside its month's cumulative update.
		// Alone, nothing a host that does not take hotpatches can install
		// satisfies its KB criterion, and the CVE is reported on it for good.
		return nil, nil, errors.Errorf("unexpected fixes for %s (%s). expected: a fix other than a hotpatch, actual: hotpatches only, please check the CVE FAQ and the KB articles and add an overrideAddVendorFix", v.CVE, tag)
	}

	for _, tag := range tags {
		if _, ok := excludedTags[tag]; !ok && needsHotpatchReview(fixesByTag[tag]) {
			if _, ok := hotpatchFixesReviewed[[2]string{v.CVE, microsoftutil.NormalizeProductName(string(tag))}]; !ok {
				// A hotpatch's follow-up update listed side by side with it
				// gates its fixed build and hides hosts that applied only the
				// hotpatch (see overrideExcludeVendorFix). Nothing in the
				// record would show it, so fail rather than log and move on.
				return nil, nil, errors.Errorf("unexpected number of KBs for %s (%s), a product offering a hotpatch. expected: <= 2, actual: > 2, please check the CVE FAQ and the KB articles and add an overrideExcludeVendorFix or hotpatchFixesReviewed", v.CVE, tag)
			}
		}
		if err := appendVendorFixConditions(conditionsByEcosystem, tag, fixesByTag[tag], bareFixesByTag[tag]); err != nil {
			return nil, nil, errors.Wrapf(err, "append vendor fix conditions for %s (%s)", v.CVE, tag)
		}
	}

	// Unconverted criteria accept no version, so they go beside the KB and fixed
	// build criteria of the same product, if any, without changing what is
	// detected.
	for _, tag := range slices.Sorted(maps.Keys(unconvertedByTag)) {
		appendConditions(conditionsByEcosystem, tag, unconvertedByTag[tag])
	}

	// Products listed in ProductStatuses but not covered by any Vendor Fix
	// remediation are registered as unfixed. An overrideFixedBuild from "" has
	// already given such a product the Vendor Fix it lacks.
	for _, pid := range v.ProductStatuses.Status.ProductID {
		if _, ok := coveredProductIDs[pid]; ok {
			continue
		}

		productName, ok := products[pid]
		if !ok {
			return nil, nil, errors.Errorf("product ID %q not found in product tree for %s", pid, v.CVE)
		}

		if isCBLMarinerOrAzureLinux(productName) {
			continue
		}

		// CVRF may list one product under several IDs of the same name and
		// spread its records across them: since their 2026-10-29 revision, the
		// 2026-Sep Chromium CVEs (CVE-2026-87429..87658) list Microsoft Edge
		// (Chromium-based) as 11655 with the Vendor Fix and as 21955 with only
		// the Severity. Criteria and detection tags are built per name, so the
		// Vendor Fix covers every ID of the name, for every product, not only
		// Edge. Otherwise the other IDs would add an unfixed criterion beside
		// the fixed one under the same tag, and every host with the product
		// would be reported (for an Edge browser product, the check below
		// fails instead). The two names for SQL Server 2022 GDR also share
		// coverage (see vendorFixCoverageName).
		//
		// For the same reason, an overrideFixedBuild or overrideNoFixedBuild
		// from "" gives such a product no Vendor Fix and does not mark it
		// unfixed (see applyOverrides): it is read by a Vendor Fix without a
		// FixedBuild only, where overrideNoFixedBuild skips the fix instead of
		// registering the product as unfixed.
		if _, ok := coveredProductNames[vendorFixCoverageName(productName)]; ok {
			continue
		}

		tag := segmentTypes.DetectionTag(productName)
		criterionProductName := microsoftutil.NormalizeProductName(productName)

		// An Edge browser product listed without a Vendor Fix is fixed in nearly
		// every case (e.g. CVE-2026-58616/62904/66798 list Chromium-based as Known
		// Affected and attach the Vendor Fix only to the platform products), and
		// registering it as unfixed reports every Edge host for good. Fail unless
		// an overrideFixedBuild from "" gave the product its fixed build (then it
		// is covered and does not get here), or an overrideNoFixedBuild from ""
		// acknowledges that it has none, which is registered as unfixed.
		if isEdgeBrowserProduct(criterionProductName) {
			if _, ok := o.unfixed[pid]; !ok {
				missingFixedBuilds = append(missingFixedBuilds, fmt.Sprintf("%s (%s)", v.CVE, criterionProductName))
				continue
			}
		}

		appendConditions(conditionsByEcosystem, tag, []criterionTypes.Criterion{{
			Type: criterionTypes.CriterionTypeVersion,
			Version: &vcTypes.Criterion{
				Vulnerable: true,
				FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnfixed},
				Package: criterionpackageTypes.Package{
					Type:   criterionpackageTypes.PackageTypeBinary,
					Binary: &binaryTypes.Package{Name: criterionProductName},
				},
			},
		}})
	}

	return conditionsByEcosystem, missingFixedBuilds, nil
}

// unconvertedVendorFixURL returns the URL that the unconverted criterion of a
// Vendor Fix of productName keeps: the fix's own URL, or, for an Edge browser
// product's fix without one, the link of the Release Notes that the entry
// lists for the product, when they give exactly one distinct link. Several
// distinct links do not tell which one is the fix's, so none is filled. The
// criteria are per product name, and so is the link: Release Notes listing any
// product ID of the name (products maps an ID to its name) count, so a product
// listed under two IDs (11655 and 21955, both "Microsoft Edge
// (Chromium-based)") gives its fixes one criterion, not one per link found.
func unconvertedVendorFixURL(v cvrf.Vulnerability, products map[string]string, productName, vendorFixURL string) string {
	if strings.TrimSpace(vendorFixURL) != "" || !isEdgeBrowserProduct(productName) {
		return vendorFixURL
	}
	var url string
	for _, r := range v.Remediations.Remediation {
		if r.Type != "Release Notes" || !slices.ContainsFunc(r.ProductID, func(id string) bool {
			return microsoftutil.NormalizeProductName(products[id]) == productName
		}) {
			continue
		}
		link := strings.TrimSpace(r.URL)
		if link == "" {
			continue
		}
		if url != "" && url != link {
			return ""
		}
		url = link
	}
	return url
}

// edgeFixedBuildKind is the kind of record that a document gives an Edge
// browser product it lists for a CVE: the set of the kinds of criteria that
// detect the product. Each goes under the top-level OR (see appendConditions)
// and detects on its own: a comparable fixed build the versions below it, a
// KB the hosts without it, and an unfixed product every version. Neither,
// the empty set, detects no version: the fix kept unconverted or dropped by
// an overrideNoFixedBuild, and any record of an entry that requires no
// customer action.
type edgeFixedBuildKind int

const edgeFixedBuildNeither edgeFixedBuildKind = 0

const (
	edgeFixedBuildComparable edgeFixedBuildKind = 1 << iota
	edgeFixedBuildKB
	edgeFixedBuildUnfixed
)

// String returns "neither" for the empty set, else its kinds joined with "+"
// ("comparable+kb").
func (k edgeFixedBuildKind) String() string {
	if k == edgeFixedBuildNeither {
		return "neither"
	}
	var kinds []string
	for _, kind := range []struct {
		kind edgeFixedBuildKind
		name string
	}{{edgeFixedBuildComparable, "comparable"}, {edgeFixedBuildKB, "kb"}, {edgeFixedBuildUnfixed, "unfixed"}} {
		if k&kind.kind != 0 {
			kinds = append(kinds, kind.name)
		}
	}
	return strings.Join(kinds, "+")
}

// recordEdgeFixedBuilds records, in e.edgeRecords, the kind of record that
// conditions, the Microsoft conditions of the entry o, give each Edge browser
// product the entry lists in its ProductStatuses or a Vendor Fix (see
// edgeFixedBuildKinds), none for an entry that lists none. Extract compares
// the documents (see mixedEdgeRecords).
func (e extractor) recordEdgeFixedBuilds(o overriddenVulnerability, conditions []conditionTypes.Condition) {
	listed := make(map[string]struct{})
	for _, pid := range o.v.ProductStatuses.Status.ProductID {
		listed[microsoftutil.NormalizeProductName(o.products[pid])] = struct{}{}
	}
	for _, r := range o.v.Remediations.Remediation {
		if r.Type != "Vendor Fix" {
			continue
		}
		for _, pid := range r.ProductID {
			listed[microsoftutil.NormalizeProductName(o.products[pid])] = struct{}{}
		}
	}

	kinds := edgeFixedBuildKinds(conditions)
	var doc map[string]edgeFixedBuildKind
	for product := range listed {
		if isEdgeBrowserProduct(product) {
			if doc == nil {
				doc = make(map[string]edgeFixedBuildKind)
			}
			doc[product] = kinds[product]
		}
	}
	e.edgeRecords[o.v.CVE] = append(e.edgeRecords[o.v.CVE], doc)
}

// mixedEdgeRecords returns "<CVE ID> (<product>): <kinds>", sorted, for each
// Edge browser product that the documents of records, per CVE ID, give more
// than one kind of record. A document that lists the CVE but not the product
// counts as unlisted when another document detects the product (any kind but
// neither): written last, it would drop the detection. Only the kinds are
// compared: documents that give a product different comparable builds pass,
// also when one of them keeps another fix of the product unconverted, which
// detects no version.
func mixedEdgeRecords(records map[string][]map[string]edgeFixedBuildKind) []string {
	var mixed []string
	for cve, docs := range records {
		products := make(map[string]struct{})
		for _, doc := range docs {
			for product := range doc {
				products[product] = struct{}{}
			}
		}
		for product := range products {
			kinds := make(map[string]struct{})
			detected := false
			for _, doc := range docs {
				if kind, ok := doc[product]; ok {
					kinds[kind.String()] = struct{}{}
					detected = detected || kind != edgeFixedBuildNeither
				}
			}
			for _, doc := range docs {
				if _, ok := doc[product]; detected && !ok {
					kinds["unlisted"] = struct{}{}
				}
			}
			if len(kinds) > 1 {
				mixed = append(mixed, fmt.Sprintf("%s (%s): %s", cve, product, strings.Join(slices.Sorted(maps.Keys(kinds)), ", ")))
			}
		}
	}
	slices.Sort(mixed)
	return mixed
}

// edgeFixedBuildKinds returns the kind of record that conditions give each
// Edge browser product a version or KB criterion of them names: comparable
// when one compares a fixed build, kb when one names a KB, and unfixed when
// one registers it as unfixed, as many as apply. A product whose criteria keep
// its fix unconverted is left out, as is one without any: both are neither,
// the zero value.
func edgeFixedBuildKinds(conditions []conditionTypes.Condition) map[string]edgeFixedBuildKind {
	m := make(map[string]edgeFixedBuildKind)
	var walk func(ca criteriaTypes.Criteria)
	walk = func(ca criteriaTypes.Criteria) {
		for _, sub := range ca.Criterias {
			walk(sub)
		}
		for _, cn := range ca.Criterions {
			if cn.Type == criterionTypes.CriterionTypeKB && cn.KB != nil && isEdgeBrowserProduct(cn.KB.Product) {
				m[cn.KB.Product] |= edgeFixedBuildKB
				continue
			}
			if cn.Type != criterionTypes.CriterionTypeVersion || cn.Version == nil || cn.Version.Package.Binary == nil || !isEdgeBrowserProduct(cn.Version.Package.Binary.Name) {
				continue
			}
			name := cn.Version.Package.Binary.Name
			switch {
			case cn.Version.Affected != nil && cn.Version.Affected.Type != rangeTypes.RangeTypeUnconverted:
				m[name] |= edgeFixedBuildComparable
			case cn.Version.Affected == nil && cn.Version.FixStatus != nil && cn.Version.FixStatus.Class == fixstatusTypes.ClassUnfixed:
				m[name] |= edgeFixedBuildUnfixed
			}
		}
	}
	for _, c := range conditions {
		walk(c.Criteria)
	}
	return m
}

// vendorFixCoverageName identifies when a Vendor Fix for one product ID also
// covers another. CVRF lists the two SQL Server 2022 GDR names with the same
// build and KB in CVE-2026-134095. Keep the other names as published: package
// name normalization can combine distinct editions, such as Teams for Mac
// Classic and New Edition.
func vendorFixCoverageName(productName string) string {
	if productName == "Microsoft SQL Server 2022 for x64-based Systems (GDR) on Windows" {
		return microsoftutil.NormalizeProductName(productName)
	}
	return productName
}

// noCustomerActionDescription is the Published.Description of a product of an
// entry that requires no customer action and lists no Vendor Fix for it: the
// entry's "Customer Action Required" note, as CVRF gives it.
const noCustomerActionDescription = "Customer Action Required: No"

// appendNoCustomerActionConditions appends the conditions of an entry that requires
// no customer action (see buildDetections): an unconverted criterion per product,
// from its Vendor Fixes, or from noCustomerActionDescription for a product listed
// only in ProductStatuses. A Vendor Fix that yields a KB or a comparable fixed
// build contradicts the note and is an error.
func appendNoCustomerActionConditions(conditionsByEcosystem map[ecosystemTypes.Ecosystem][]conditionTypes.Condition, o overriddenVulnerability) error {
	v, products := o.v, o.products
	coveredProductNames := make(map[string]struct{})
	for ri, r := range v.Remediations.Remediation {
		if r.Type != "Vendor Fix" {
			continue
		}
		for _, pid := range r.ProductID {
			productName, ok := products[pid]
			if !ok {
				return errors.Errorf("product ID %q not found in product tree", pid)
			}
			if isCBLMarinerOrAzureLinux(productName) {
				continue
			}
			coveredProductNames[vendorFixCoverageName(productName)] = struct{}{}

			criterionProductName := o.vendorFixProductName(ri, productName)
			fixedBuildCriterion, err := buildFixedBuildCriterion(v.CVE, criterionProductName, r.FixedBuild)
			var conversionErr *fixedBuildConversionError
			if err != nil && (r.FixedBuild != o.listedFixedBuild(ri) || !errors.As(err, &conversionErr)) {
				return errors.Wrap(err, "build fixed build criterion")
			}
			if buildKBCriterion(criterionProductName, r.Description) != nil || fixedBuildCriterion != nil {
				return errors.Errorf("unexpected Vendor Fix. expected: no KB and no comparable FixedBuild, actual: KB %q, FixedBuild %q for %q, please check the CVE FAQ", r.Description, r.FixedBuild, productName)
			}
			if _, ok := o.noFixedBuild[ri]; ok {
				continue
			}
			url := unconvertedVendorFixURL(v, products, criterionProductName, r.URL)
			if conversionErr != nil {
				slog.Warn("could not convert CVRF FixedBuild", slog.Any("err", conversionErr))
				appendConditions(conditionsByEcosystem, segmentTypes.DetectionTag(productName), []criterionTypes.Criterion{
					*newUnconvertedCriterion(criterionProductName, o.listedFixedBuild(ri), r.Description, url),
				})
				continue
			}
			uc, err := buildUnconvertedCriterion(v.CVE, criterionProductName, r.FixedBuild, o.listedFixedBuild(ri), r.Description, url)
			if err != nil {
				return errors.Wrap(err, "build unconverted criterion")
			}
			if uc != nil {
				appendConditions(conditionsByEcosystem, segmentTypes.DetectionTag(productName), []criterionTypes.Criterion{*uc})
			}
		}
	}

	for _, pid := range v.ProductStatuses.Status.ProductID {
		productName, ok := products[pid]
		if !ok {
			return errors.Errorf("product ID %q not found in product tree", pid)
		}
		if isCBLMarinerOrAzureLinux(productName) {
			continue
		}
		// A Vendor Fix of one ID covers the other IDs of the same product,
		// as in buildDetections.
		if _, ok := coveredProductNames[vendorFixCoverageName(productName)]; ok {
			continue
		}
		appendConditions(conditionsByEcosystem, segmentTypes.DetectionTag(productName), []criterionTypes.Criterion{*newUnconvertedCriterion(microsoftutil.NormalizeProductName(productName), "", noCustomerActionDescription, "")})
	}

	return nil
}

// customerActionRequired reports the "Customer Action Required" note of the
// entry. An entry without the note requires customer action, as every entry
// did before Microsoft added the note.
func customerActionRequired(v cvrf.Vulnerability) (bool, error) {
	for _, n := range v.Notes.Note {
		if n.Title != "Customer Action Required" {
			continue
		}
		switch n.Text {
		case "Yes":
			return true, nil
		case "No":
			return false, nil
		default:
			return false, errors.Errorf("unexpected Customer Action Required note. expected: %q, actual: %q", []string{"Yes", "No"}, n.Text)
		}
	}
	return true, nil
}

func appendConditions(conditionsByEcosystem map[ecosystemTypes.Ecosystem][]conditionTypes.Condition, tag segmentTypes.DetectionTag, cns []criterionTypes.Criterion) {
	conditions, idx := conditionIndex(conditionsByEcosystem[ecosystemTypes.EcosystemTypeMicrosoft], tag)

	for _, cn := range cns {
		switch cn.Type {
		case criterionTypes.CriterionTypeKB:
			// KB criterions go under a nested AND sub-criteria per product so
			// that dual-track KBs (Monthly Rollup + Security Only) require ALL
			// to be unapplied before reporting a vulnerability. The KBs of
			// another product under the same tag (the 2026-Nov .NET runtime and
			// SDK, see vendorFixProductName) get an AND of their own under the
			// top-level OR: a KB query accepts only the products it is given
			// (kbcriterion.Query.AcceptProducts), so one AND holding both would
			// never report a host that has only one of them.
			kbIdx := slices.IndexFunc(conditions[idx].Criteria.Criterias, func(ca criteriaTypes.Criteria) bool {
				return isKBCriteria(ca) && !slices.ContainsFunc(ca.Criterions, func(e criterionTypes.Criterion) bool {
					return e.KB.Product != cn.KB.Product
				})
			})
			if kbIdx == -1 {
				conditions[idx].Criteria.Criterias = append(conditions[idx].Criteria.Criterias, criteriaTypes.Criteria{
					Operator: criteriaTypes.CriteriaOperatorTypeAND,
				})
				kbIdx = len(conditions[idx].Criteria.Criterias) - 1
			}
			if !slices.ContainsFunc(conditions[idx].Criteria.Criterias[kbIdx].Criterions, func(e criterionTypes.Criterion) bool {
				return criterionTypes.Compare(e, cn) == 0
			}) {
				conditions[idx].Criteria.Criterias[kbIdx].Criterions = append(conditions[idx].Criteria.Criterias[kbIdx].Criterions, cn)
			}
		default:
			// Version criterions go directly under the top-level OR.
			if !slices.ContainsFunc(conditions[idx].Criteria.Criterions, func(e criterionTypes.Criterion) bool {
				return criterionTypes.Compare(e, cn) == 0
			}) {
				conditions[idx].Criteria.Criterions = append(conditions[idx].Criteria.Criterions, cn)
			}
		}
	}

	conditionsByEcosystem[ecosystemTypes.EcosystemTypeMicrosoft] = conditions
}

// conditionIndex returns the index of the tag's condition, appending an
// empty top-level OR condition for the tag when there is none yet.
func conditionIndex(conditions []conditionTypes.Condition, tag segmentTypes.DetectionTag) ([]conditionTypes.Condition, int) {
	if idx := slices.IndexFunc(conditions, func(c conditionTypes.Condition) bool {
		return c.Tag == tag
	}); idx != -1 {
		return conditions, idx
	}
	conditions = append(conditions, conditionTypes.Condition{
		Criteria: criteriaTypes.Criteria{Operator: criteriaTypes.CriteriaOperatorTypeOR},
		Tag:      tag,
	})
	return conditions, len(conditions) - 1
}

// isKBCriteria reports whether ca is a nested AND sub-criteria that holds a
// condition's KB criterions, one per product (see appendConditions). A gated version
// sub-criteria (see appendVendorFixConditions) also is an AND, but it holds a
// version criterion, so it never matches.
func isKBCriteria(ca criteriaTypes.Criteria) bool {
	return ca.Operator == criteriaTypes.CriteriaOperatorTypeAND && len(ca.Criterias) == 0 && !slices.ContainsFunc(ca.Criterions, func(cn criterionTypes.Criterion) bool {
		return cn.Type != criterionTypes.CriterionTypeKB
	})
}

// bareFix is a Vendor Fix of one product that gives neither a KB nor a fixed
// build, which buildDetections keeps unconverted, outside the vendorFixes.
type bareFix struct {
	// listedFixedBuild is the FixedBuild CVRF lists for it, before overrides.
	listedFixedBuild string
	hotpatch         bool
}

// vendorFix holds the criterions built from one Vendor Fix remediation for
// one product.
type vendorFix struct {
	hotpatch bool
	kbs      []criterionTypes.Criterion
	version  *criterionTypes.Criterion
	// conversionErr is the error of a FixedBuild CVRF lists that did not
	// convert, which buildDetections keeps in an unconverted criterion. Such
	// a fix has no version, so a tag offering a hotpatch keeps it only when
	// every fix of the tag failed to convert and has a KB (see
	// appendVendorFixConditions).
	conversionErr *fixedBuildConversionError
}

// hasCriterion reports whether f can contribute a KB or version check.
func (f vendorFix) hasCriterion() bool {
	return len(f.kbs) > 0 || f.version != nil
}

// equal reports whether f and g give the same criterions.
func (f vendorFix) equal(g vendorFix) bool {
	return f.hotpatch == g.hotpatch &&
		(f.version == nil) == (g.version == nil) &&
		(f.version == nil || criterionTypes.Compare(*f.version, *g.version) == 0) &&
		slices.EqualFunc(f.kbs, g.kbs, func(x, y criterionTypes.Criterion) bool { return criterionTypes.Compare(x, y) == 0 })
}

// isHotpatchSubType reports whether a remediation SubType denotes a hotpatch.
// CVRF spells it "Security Hotpatch Update", "SecurityHotpatchUpdate",
// "Security HotPatch Update" (2025-May) and "AzureHotpatch" (2023-Sep).
func isHotpatchSubType(subType string) bool {
	return strings.Contains(strings.ToLower(subType), "hotpatch")
}

// addVendorFixes appends the overrideAddVendorFix of the entry to the fixes
// of their products, and returns the tags with fixes and the KB IDs added,
// keyed by [2]string{product name after microsoftutil.NormalizeProductName, KB ID}.
// A product is one CVRF lists with a Vendor Fix, kept or excluded.
func addVendorFixes(o overriddenVulnerability, tags []segmentTypes.DetectionTag, excludedTags map[segmentTypes.DetectionTag][]string, fixesByTag map[segmentTypes.DetectionTag][]vendorFix) ([]segmentTypes.DetectionTag, map[[2]string]struct{}, error) {
	addedKBIDs := make(map[[2]string]struct{})
	for _, i := range o.addedVendorFixes() {
		a := cvrfOverrides[i]
		tag := segmentTypes.DetectionTag(a.product)
		fixes, listed := fixesByTag[tag]
		_, excluded := excludedTags[tag]
		if !excluded && !slices.ContainsFunc(fixes, vendorFix.hasCriterion) {
			return nil, nil, errors.Errorf("unexpected overrideAddVendorFix for %s. expected: a product listed with a Vendor Fix that yields a criterion, actual: %q, please use an overrideAddProduct if CVRF omits it, or check its Vendor Fix if CVRF lists it without a KB ID or a usable fixed build", o.v.CVE, a.product)
		}
		if !listed {
			tags = append(tags, tag)
		}

		product := microsoftutil.NormalizeProductName(a.product)
		version, err := buildFixedBuildCriterion(o.v.CVE, product, a.fixedBuild)
		if err != nil {
			return nil, nil, errors.Wrap(err, "build fixed build criterion")
		}
		f := vendorFix{hotpatch: a.hotpatch, version: version}
		if kb := buildKBCriterion(product, a.kbID); kb != nil {
			f.kbs = append(f.kbs, *kb)
		}
		if !f.hasCriterion() {
			return nil, nil, errors.Errorf("unexpected overrideAddVendorFix for %s (%s). expected: a numeric KB ID or a usable fixed build, actual: KB ID %q, fixed build %q", o.v.CVE, a.product, a.kbID, a.fixedBuild)
		}
		// The product has the fix either way, so an excluded KB counts as moved.
		addedKBIDs[[2]string{product, a.kbID}] = struct{}{}
		if slices.ContainsFunc(fixesByTag[tag], f.equal) {
			// CVRF lists the fix now: the override changes nothing and is
			// reported as unused. A fix of the same KB at another fixed build
			// is still added, as the override corrects CVRF's.
			continue
		}
		fixesByTag[tag] = append(fixesByTag[tag], f)
		o.usage.use(i)
	}
	return tags, addedKBIDs, nil
}

// hotpatchFixesReviewed acknowledges detection tags, keyed by [2]string{CVE
// ID, product name after microsoftutil.NormalizeProductName}, that offer a
// hotpatch and list more than two KBs (see needsHotpatchReview) but were
// checked against the CVE FAQ and the KB articles and need no
// overrideExcludeVendorFix.
var hotpatchFixesReviewed = map[[2]string]struct{}{}

// needsHotpatchReview reports whether a detection tag offering a hotpatch
// lists more than two distinct KBs, i.e. more than the usual hotpatch and
// cumulative update pair. Such extra updates have been follow-ups offered only
// after the monthly hotpatch (2026-Aug), which CVRF cannot express; reading
// the CVE FAQ and the KB articles decides between overrideExcludeVendorFix and
// hotpatchFixesReviewed.
func needsHotpatchReview(fixes []vendorFix) bool {
	if !slices.ContainsFunc(fixes, func(f vendorFix) bool { return f.hotpatch }) {
		return false
	}
	kbIDs := make(map[string]struct{})
	for _, f := range fixes {
		for _, kb := range f.kbs {
			kbIDs[kb.KB.KBID] = struct{}{}
		}
	}
	return len(kbIDs) > 2
}

// kblessHotpatchFixRemedy is the remedy for a fix without a KB ID of a
// product offering a hotpatch whose fixed builds do not convert. An
// overrideExcludeVendorFix selects a fix by its KB ID, so it cannot drop one
// without, and comparable builds alone leave the KB ID the gates need
// missing. A fix added back with its KB ID and no fixed build joins the KBs
// of the others (see appendVendorFixConditions).
const kblessHotpatchFixRemedy = "please drop the fix via an overrideNoFixedBuild from the FixedBuild it lists if it does not fix the CVE on its own, or else also add it back with its KB ID via an overrideAddVendorFix"

// appendVendorFixConditions appends the criterions of all Vendor Fix
// remediations of one detection tag. bareFixes are the Vendor Fixes of the
// tag that give neither a KB nor a fixed build, which fixes leaves out.
//
// Without a hotpatch, every version criterion goes directly under the
// top-level OR, as before. A bare hotpatch gates nothing, so it makes the
// product one offering a hotpatch only where no fix gives a comparable build.
// There the KBs alone are the condition, and the cumulative update's KB would
// stand in for the hotpatch's, so the fixes take the path with a hotpatch,
// whose KB-only condition fails on it. Beside a comparable build they take
// the path without one, as on nightly and as needsHotpatchReview, which sees
// only fixes, counts them.
//
// With a hotpatch, a host is fixed by whichever servicing track it follows:
// a hotpatch-enrolled host sits at the hotpatch build, which is below the
// fixed build of the cumulative update released alongside it, so an ungated
// "version < <cumulative update build>" reports it although it applied the
// hotpatch that Microsoft lists as the fix. Each version criterion is
// therefore ANDed with the KB criterions of every fix whose fixed build is
// strictly lower ("those KBs are unapplied"):
//
//	OR
//	├─ AND( KB(f1) unapplied, ..., KB(fn) unapplied )
//	├─ version < f1
//	├─ AND( KB(f1) unapplied, version < f2 )
//	└─ AND( KB(f1) unapplied, KB(f2) unapplied, version < f3 )
//
// The lowest build stays ungated: no other fix can have fixed a host below
// it, and keeping it plain retains version-based detection for hosts whose
// KB state is unknown. Ordering is by build, not by SubType, because
// Microsoft has shipped hotpatches whose build is above the cumulative
// update's (e.g. Windows Server 2022 in 2022-Feb: 10.0.20348.525 vs .524).
func appendVendorFixConditions(conditionsByEcosystem map[ecosystemTypes.Ecosystem][]conditionTypes.Condition, tag segmentTypes.DetectionTag, fixes []vendorFix, bareFixes []bareFix) error {
	hotpatch := slices.ContainsFunc(fixes, func(f vendorFix) bool { return f.hotpatch })
	if !hotpatch && slices.ContainsFunc(bareFixes, func(b bareFix) bool { return b.hotpatch }) {
		hotpatch = !slices.ContainsFunc(fixes, func(f vendorFix) bool { return f.version != nil })
	}
	if !hotpatch {
		for _, f := range fixes {
			cns := slices.Clone(f.kbs)
			if f.version != nil {
				cns = append(cns, *f.version)
			}
			if len(cns) != 0 {
				appendConditions(conditionsByEcosystem, tag, cns)
			}
		}
		return nil
	}

	// No fix of the tag gives a comparable fixed build, e.g. a Windows product
	// productRangeType does not know yet, whose cumulative update and hotpatch
	// builds are each kept as published in an unconverted criterion (see
	// buildDetections), beside any fix given no FixedBuild: there is no
	// version criterion to gate. The KBs alone are the condition, an AND that
	// a host applying any of the fixes leaves, as for fixes without a hotpatch.
	// A fix without a KB still fails, as a host that applied only that fix
	// would be reported: one whose FixedBuild does not convert below, and one
	// that gives no FixedBuild either here.
	if !slices.ContainsFunc(fixes, func(f vendorFix) bool { return f.version != nil || len(f.kbs) == 0 }) {
		if len(bareFixes) > 0 {
			return errors.Errorf("unexpected Vendor Fix without a numeric KB ID or a usable FixedBuild for a product offering a hotpatch whose FixedBuilds do not convert. expected: a KB ID for every fix, actual: none for the fix that lists FixedBuild %q, %s", bareFixes[0].listedFixedBuild, kblessHotpatchFixRemedy)
		}
		for _, f := range fixes {
			appendConditions(conditionsByEcosystem, tag, f.kbs)
		}
		return nil
	}
	if !slices.ContainsFunc(fixes, func(f vendorFix) bool { return f.version != nil }) {
		// No fix gives a comparable build, and one has no KB either (else the
		// KBs alone served above), so nothing gates for a host that applied
		// only it. Its FixedBuild did not convert: a fix that gives neither a
		// KB nor a FixedBuild never enters fixes.
		f := fixes[slices.IndexFunc(fixes, func(f vendorFix) bool { return len(f.kbs) == 0 })]
		return errors.Wrapf(f.conversionErr, "unexpected Vendor Fix without a numeric KB ID for a product offering a hotpatch whose FixedBuilds do not convert. expected: a KB ID for every fix, actual: none for this fix, %s", kblessHotpatchFixRemedy)
	}

	type versionedFix struct {
		build windowsversion.Version
		fix   vendorFix
	}
	vfs := make([]versionedFix, 0, len(fixes))
	for _, f := range fixes {
		if f.conversionErr != nil {
			// Not every fix failed to convert (see above), so this one would
			// have to be ordered among the others, which a build that does
			// not convert cannot be: its KB could not gate the right builds.
			return errors.Wrap(f.conversionErr, "cannot order FixedBuilds for a product offering a hotpatch, please give the FixedBuild a comparable build via an overrideFixedBuild")
		}
		if len(f.kbs) == 0 {
			// Without a KB the fix cannot gate the builds of the fixes above
			// it, which brings back the false positive the gating removes.
			// A Vendor Fix yielding neither criterion never reaches here, so
			// the fix has a fixed build to locate it by.
			return errors.Errorf("unexpected Vendor Fix without a numeric KB ID for a product offering a hotpatch. expected: a KB ID for the fix at %q, actual: none, please exclude the fix via an overrideExcludeVendorFix if it does not fix the CVE on its own, or give the overrideAddVendorFix a KB ID", f.version.Version.Affected.Range[0].LessThan)
		}
		appendConditions(conditionsByEcosystem, tag, f.kbs)

		if f.version == nil {
			// Without a fixed build the fix cannot be ordered, so its KB
			// would never gate the other fixes' builds. Such a fix needs
			// adding back with a fixed build by an overrideAddVendorFix.
			return errors.Errorf("unexpected Vendor Fix without a usable FixedBuild for a product offering a hotpatch. expected: a fixed build for KBs %q, actual: none, please exclude the fix via an overrideExcludeVendorFix and add it with a fixed build via an overrideAddVendorFix, or give the overrideAddVendorFix a fixed build", func() []string {
				ids := make([]string, 0, len(f.kbs))
				for _, kb := range f.kbs {
					ids = append(ids, kb.KB.KBID)
				}
				return ids
			}())
		}
		if f.version.Version.Affected.Type != rangeTypes.RangeTypeMicrosoftWindows {
			return errors.Errorf("unexpected range type for a product offering a hotpatch. expected: %q, actual: %q", rangeTypes.RangeTypeMicrosoftWindows, f.version.Version.Affected.Type)
		}
		b, err := windowsversion.NewVersion(f.version.Version.Affected.Range[0].LessThan)
		if err != nil {
			return errors.Wrapf(err, "parse fixed build %q", f.version.Version.Affected.Range[0].LessThan)
		}
		vfs = append(vfs, versionedFix{build: b, fix: f})
	}

	// Ordering builds across servicing branches is meaningless, and a build
	// leaked from a sibling branch would gate the real one. Such values need
	// an overrideFixedBuild.
	for _, vf := range vfs {
		if vf.build.Major != vfs[0].build.Major || vf.build.Minor != vfs[0].build.Minor || vf.build.Build != vfs[0].build.Build {
			return errors.Errorf("unexpected servicing branch mix among fixed builds. expected: %q, actual: %q, please add an overrideFixedBuild", vfs[0].build.String(), vf.build.String())
		}
	}

	for _, vf := range vfs {
		var gates []criterionTypes.Criterion
		for _, lower := range vfs {
			if lower.build.Compare(vf.build) >= 0 {
				continue
			}
			for _, kb := range lower.fix.kbs {
				if !slices.ContainsFunc(gates, func(e criterionTypes.Criterion) bool { return criterionTypes.Compare(e, kb) == 0 }) {
					gates = append(gates, kb)
				}
			}
		}

		if len(gates) == 0 {
			appendConditions(conditionsByEcosystem, tag, []criterionTypes.Criterion{*vf.fix.version})
			continue
		}
		appendGatedCondition(conditionsByEcosystem, tag, criteriaTypes.Criteria{
			Operator:   criteriaTypes.CriteriaOperatorTypeAND,
			Criterions: append(gates, *vf.fix.version),
		})
	}

	return nil
}

// appendGatedCondition appends a gated version sub-criteria (see
// appendVendorFixConditions) under the top-level OR of the tag's condition.
func appendGatedCondition(conditionsByEcosystem map[ecosystemTypes.Ecosystem][]conditionTypes.Condition, tag segmentTypes.DetectionTag, ca criteriaTypes.Criteria) {
	conditions, idx := conditionIndex(conditionsByEcosystem[ecosystemTypes.EcosystemTypeMicrosoft], tag)

	if !slices.ContainsFunc(conditions[idx].Criteria.Criterias, func(e criteriaTypes.Criteria) bool {
		return criteriaTypes.Compare(e, ca) == 0
	}) {
		conditions[idx].Criteria.Criterias = append(conditions[idx].Criteria.Criterias, ca)
	}

	conditionsByEcosystem[ecosystemTypes.EcosystemTypeMicrosoft] = conditions
}

// cleanFixedBuild applies the generic cleanup to a raw CVRF FixedBuild value.
// It is shared between buildFixedBuildCriterion and applyOverrides so that
// both agree on the FixedBuild an overrideFixedBuild names.
func cleanFixedBuild(rawFixedBuild string) string {
	fixedBuild := strings.TrimSpace(rawFixedBuild)
	fixedBuild = strings.TrimRight(fixedBuild, ".")
	fixedBuild = strings.TrimPrefix(fixedBuild, "Fixed Version ")

	// Remove zero-width spaces (U+200B)
	return strings.ReplaceAll(fixedBuild, "\u200b", "")
}

// releaseCandidateTagRE matches a FixedBuild that is exactly a dotted number
// followed by a prerelease tag that names no exact version: either " RC<digits>"
// (e.g. "11.0 RC1") or the Visual Studio Insiders channel " Insiders <digits>"
// (e.g. "18.12 Insiders 3"). Semver-style .NET prereleases (e.g. "11.0.0-rc.2")
// are exact versions and are compared instead (see dotnetPrereleaseRE).
var releaseCandidateTagRE = regexp.MustCompile(`^\d+(\.\d+)+( RC\d+| Insiders \d+)$`)

// dotnetPrereleaseRE matches the prerelease part of a .NET runtime or SDK FixedBuild
// that is compared as is: "rc.<digits>" or "preview.<digits>" with an optional build
// suffix (e.g. "rc.2" of "11.0.0-rc.2", "rc.3.26522.148" of "11.0.100-rc.3.26522.148",
// "preview.4.24266.19" of "9.0.0-preview.4.24266.19"). The .NET range types order
// them by semver precedence, so a preview ranks below an rc and both below the
// release: "< 9.0.0-preview.4.24266.19" (CVE-2026-109478, fixed during the 9.0
// previews) covers the earlier 9.0 previews and no released 9.0. Other prerelease
// parts (e.g. "rc", "rc.2-final", "servicing.21220.11") do not convert: such a value
// as CVRF lists it is kept in an unconverted criterion with a warning (see
// buildDetections), and an overrideFixedBuild can give the fix a comparable build.
var dotnetPrereleaseRE = regexp.MustCompile(`^(preview|rc)\.\d+(\.\d+)*$`)

// vendorFixProductName returns the product name that the criterions of one Vendor
// Fix use: microsoftutil.NormalizeProductName, then, for a .NET 8.0-11.0 product, the
// runtime or the SDK name (see dotnetProductNames) that its FixedBuild calls for.
//
// The name CVRF gives these products does not tell the runtime from the SDK, and
// Microsoft has changed it over time, also in documents it revised later. In the
// documents as fetched on 2026-11-12, ".NET X installed on <OS>" holds the runtime up
// to 2026-May, the SDK in 2026-Oct and both in 2026-Nov, even as separate Vendor Fixes
// of one product (e.g. CVE-2026-114151 lists 10.0.15, 10.0.115 and 10.0.404 under
// ".NET 10.0 installed on Windows"), and ".NET X runtime installed on <OS>" holds the
// runtime from 2026-Jun to 2026-Oct and the SDK in 2026-Sep and 2026-Oct too (e.g.
// CVE-2026-58649 lists "8.0.130, 8.0.424" under it). The FixedBuild of each Vendor Fix
// tells them apart, whichever of the two names CVRF uses:
//   - one runtime version, which the SDK parser does not take (e.g. "10.0.15",
//     "11.0.0-rc.2", "9.0.0-preview.4.24266.19"; see isDotNetRuntimeFixedBuild): the
//     runtime, ".NET X runtime installed on <OS>"
//   - no version (e.g. "", "11.0 RC1", a fix listing only a KB): the name CVRF lists
//     is kept as is, as nothing else tells, so that name decides it: productRangeType
//     takes ".NET X installed on <OS>" for the SDK and ".NET X runtime installed on
//     <OS>" for the runtime, whichever the document meant (e.g. a KB-only fix under
//     ".NET 8.0 installed on Linux" in a CVE before 2026-Jun, the runtime then, would
//     go to the SDK). It shows in the KB criterion, the KB record and the unconverted
//     criterion, as such a FixedBuild gives no comparable version criterion. The only
//     such fixes so far, the 2026-Sep "11.0 RC1" ones, list no KB
//   - one value that reads as a version (not versionless, see isVersionlessFixedBuild)
//     but that neither the runtime nor the SDK parser takes (e.g. the mistyped
//     "10.0 3"): it tells neither, as no version does, so the name CVRF lists is kept
//     too. Its
//     parser rejects the value, which is kept in an unconverted criterion with a
//     warning under that name (see buildDetections), and an overrideFixedBuild from it
//     gives the fix a comparable build there. Under the SDK name, a mistyped runtime
//     version would carry the fix's KB to the SDK, whose parser rejects the corrected
//     version too
//   - anything else: the SDK, ".NET X installed on <OS>". An SDK version is a feature
//     band, patch 100 or above, comma-separated when there are several (e.g.
//     "10.0.115", "8.0.130, 8.0.424", "11.0.100-rc.2"), and buildDotNetSDKCriterion
//     fails on any other value (e.g. the runtime versions "10.0.15, 10.0.16", or a
//     value that names no version, which the runtime would take as versionless and
//     drop): such a value as CVRF lists it is kept in an unconverted criterion with a
//     warning rather than skipped (see buildDetections), and an overrideFixedBuild can
//     give the fix a comparable build
//
// The name is decided from the FixedBuild CVRF lists, before overrideFixedBuild and
// overrideNoFixedBuild (see overriddenVulnerability.vendorFixProductName), and a
// Vendor Fix that CVRF does not list takes the name as is. For every other product it
// is microsoftutil.NormalizeProductName.
func vendorFixProductName(productName, rawFixedBuild string) string {
	n := microsoftutil.NormalizeProductName(productName)
	runtime, sdk, ok := dotnetProductNames(n)
	if !ok {
		return n
	}
	switch fixedBuild := cleanFixedBuild(rawFixedBuild); {
	case fixedBuild == "" || releaseCandidateTagRE.MatchString(fixedBuild):
		return n
	case isDotNetRuntimeFixedBuild(fixedBuild):
		return runtime
	case !isVersionlessFixedBuild(fixedBuild) && !isDotNetSDKVersion(fixedBuild):
		return n
	default:
		return sdk
	}
}

// dotnetProductNames returns the runtime and the SDK name of a .NET 8.0-11.0 product
// named either way: ".NET X runtime installed on <OS>", which productRangeType maps to
// the runtime range type, or ".NET X installed on <OS>", which it maps to the SDK range
// type. ok is false for any other product, such as ".NET 6.0 installed on <OS>" (the
// runtime) and ".NET 8.0", or a product productRangeType does not know, which
// buildFixedBuildCriterion reports.
func dotnetProductNames(productName string) (runtime, sdk string, ok bool) {
	rt, err := productRangeType(productName)
	if err != nil {
		return "", "", false
	}
	switch rt {
	case rangeTypes.RangeTypeMicrosoftDotNetCoreSDK:
		dotnet, platform, found := strings.Cut(productName, " installed on ")
		if !found {
			return "", "", false
		}
		return fmt.Sprintf("%s runtime installed on %s", dotnet, platform), productName, true
	case rangeTypes.RangeTypeMicrosoftDotNetCoreRuntime:
		dotnet, platform, found := strings.Cut(productName, " runtime installed on ")
		if !found {
			return "", "", false
		}
		return productName, fmt.Sprintf("%s installed on %s", dotnet, platform), true
	default:
		return "", "", false
	}
}

// isDotNetRuntimeFixedBuild reports whether a .NET FixedBuild is one runtime version:
// one that parses as a .NET runtime version but not as an SDK version (e.g. "10.0.15",
// "11.0.0", "9.0.0-preview.4.24266.19"). The runtime parser takes any semantic
// version, an SDK feature band too, so the SDK parser, which takes only a feature
// band, tells them apart. One that names an SDK feature band (e.g. "10.0.115"), no
// version at all (e.g. "", "11.0 RC1"), or several versions (e.g. "10.0.15,
// 10.0.115"; a runtime criterion compares one version) is not.
func isDotNetRuntimeFixedBuild(fixedBuild string) bool {
	if fixedBuild == "" || strings.Contains(fixedBuild, ",") {
		return false
	}
	if _, err := dotnetcoreruntimeversion.NewVersion(fixedBuild); err != nil {
		return false
	}
	_, err := dotnetcoresdkversion.NewVersion(fixedBuild)
	return err != nil
}

// isDotNetSDKVersion reports whether fixedBuild is one version the SDK parser
// takes, a feature band, patch 100 or above (e.g. "10.0.115", "11.0.100-rc.2"). A
// value buildDotNetSDKCriterion then rejects (e.g. a prerelease of a band other than
// X.Y.100) still names the SDK.
func isDotNetSDKVersion(fixedBuild string) bool {
	_, err := dotnetcoresdkversion.NewVersion(fixedBuild)
	return err == nil
}

// buildDotNetSDKCriterion builds the criterion of a .NET SDK product. Its FixedBuild
// lists the fixed version of each affected SDK feature band, comma-separated when
// more than one (e.g. "8.0.130, 8.0.424": the 1xx band is fixed in 8.0.130 and the
// 4xx band in 8.0.424). Each fixed version only covers its own band: "X.Y.B00 <= v
// < fixed". The first release of a band (e.g. "10.0.400") is the fix of the band
// before it, which Microsoft retires by moving its users to the next band: "X.Y.(B-1)00
// <= v < X.Y.B00" (the CVE-2026-58649 advisory lists "10.0.3xx: >= 10.0.300, <=
// 10.0.399, patched 10.0.400"). The 1xx band is serviced alongside the later bands
// rather than retired, so X.Y.200 covers no released band and gives no range. CVRF
// does not always list every affected band (see overrideFixedBuild).
// X.Y.100, the first release of X.Y, or a prerelease of it (e.g. "11.0.100-rc.3", see
// dotnetPrereleaseRE) fixes the prereleases before it, which are all the SDKs of X.Y
// below it: "v < fixed" (e.g. the CVE-2026-114151 advisory lists "11.0.100-preview.1
// <= SDK < 11.0.100" as affected, fixed in 11.0.100). A prerelease of any other version
// fails.
func buildDotNetSDKCriterion(productName, fixedBuild string) (*criterionTypes.Criterion, error) {
	n := strings.Count(fixedBuild, ",") + 1
	ranges := make([]rangeTypes.Range, 0, n)
	fixed := make([]string, 0, n)
	for f := range strings.SplitSeq(fixedBuild, ",") {
		f = strings.TrimSpace(f)
		if releaseCandidateTagRE.MatchString(f) {
			continue
		}
		v, err := dotnetcoresdkversion.NewVersion(f)
		if err != nil {
			return nil, errors.Wrap(err, "dotnetcoresdkversion.NewVersion")
		}
		if v.Prerelease != "" && !dotnetPrereleaseRE.MatchString(v.Prerelease) {
			return nil, errors.Errorf("unexpected .NET SDK prerelease. expected: %q, actual: %q", dotnetPrereleaseRE.String(), f)
		}

		switch band := v.FeatureBand(); {
		case v.Prerelease != "" && (band != 1 || v.BandPatch() != 0):
			return nil, errors.Errorf("unexpected .NET SDK prerelease. expected: %q, actual: %q", "a prerelease of X.Y.100", f)
		case band == 1 && v.BandPatch() == 0:
			ranges = append(ranges, rangeTypes.Range{LessThan: f})
			fixed = append(fixed, f)
		case v.BandPatch() != 0:
			ranges = append(ranges, rangeTypes.Range{GreaterEqual: fmt.Sprintf("%d.%d.%d00", v.Major, v.Minor, band), LessThan: f})
			fixed = append(fixed, f)
		case band > 2:
			ranges = append(ranges, rangeTypes.Range{GreaterEqual: fmt.Sprintf("%d.%d.%d00", v.Major, v.Minor, band-1), LessThan: f})
			fixed = append(fixed, f)
		}
	}
	if len(ranges) == 0 {
		return nil, nil
	}

	return &criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeVersion,
		Version: &vcTypes.Criterion{
			Vulnerable: true,
			FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
			Package: criterionpackageTypes.Package{
				Type:   criterionpackageTypes.PackageTypeBinary,
				Binary: &binaryTypes.Package{Name: productName},
			},
			Affected: &affectedTypes.Affected{
				Type:  rangeTypes.RangeTypeMicrosoftDotNetCoreSDK,
				Range: ranges,
				Fixed: fixed,
			},
		},
	}, nil
}

// fixedBuildConversionError marks a published build that cannot be compared.
// Vendor Fix extraction can retain it as unconverted. The same error in an
// explicit override still fails, since the override should supply a usable build.
type fixedBuildConversionError struct{ error }

func (e *fixedBuildConversionError) Unwrap() error { return e.error }

func buildFixedBuildCriterion(cveID, productName, rawFixedBuild string) (*criterionTypes.Criterion, error) {
	fixedBuild := cleanFixedBuild(rawFixedBuild)

	if fixedBuild == "" {
		return nil, nil
	}

	rt, err := productRangeType(productName)
	if err != nil {
		err = errors.Wrapf(err, "unexpected FixedBuild format for %s (%s): %q", cveID, productName, fixedBuild)
		if isEdgeBrowserFamily(productName) {
			// An Edge browser product fails without a usable build rather
			// than being kept unconverted (see buildDetections), as the Edge
			// release notes give every fixed build: a product named as one
			// that productRangeType does not list yet fails alike.
			return nil, err
		}
		return nil, &fixedBuildConversionError{err}
	}

	// .NET SDK products (".NET X installed on <OS>"; vendorFixProductName gives a
	// Vendor Fix this name or the runtime one from its FixedBuild)
	if rt == rangeTypes.RangeTypeMicrosoftDotNetCoreSDK {
		c, err := buildDotNetSDKCriterion(productName, fixedBuild)
		if err != nil {
			return nil, &fixedBuildConversionError{errors.Wrapf(err, "build .NET SDK criterion for %s (%s)", cveID, productName)}
		}
		return c, nil
	}

	if rt == rangeTypes.RangeTypeUnknown || isVersionlessFixedBuild(fixedBuild) {
		return nil, nil
	}
	if err := validateFixedBuild(rt, productName, fixedBuild); err != nil {
		err = errors.Wrapf(err, "unexpected FixedBuild format for %s (%s): %q", cveID, productName, fixedBuild)
		if errors.Is(err, errUnhandledFixedBuildRangeType) {
			return nil, err
		}
		return nil, &fixedBuildConversionError{err}
	}

	return &criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeVersion,
		Version: &vcTypes.Criterion{
			Vulnerable: true,
			FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
			Package: criterionpackageTypes.Package{
				Type:   criterionpackageTypes.PackageTypeBinary,
				Binary: &binaryTypes.Package{Name: productName},
			},
			Affected: &affectedTypes.Affected{
				Type:  rt,
				Range: []rangeTypes.Range{{LessThan: fixedBuild}},
				Fixed: []string{fixedBuild},
			},
		},
	}, nil
}

// isVersionlessFixedBuild reports whether a FixedBuild (after cleanFixedBuild and
// overrideFixedBuild) names no version that a range type can compare. These are the
// non-version values that appear in raw CVRF FixedBuild fields:
//   - Values not starting with a digit: URLs (e.g. "https://aka.ms/..."),
//     descriptive text (e.g. "App Build 14.43.49498, Platform Build 14.0.49494"),
//     prefixed versions (e.g. "v1.001", "V1.002", "OMI Version 1.6.8-1"),
//     package names (e.g. "regex-1.8.4", "h2-0.3.26"), KB references (e.g. "KB5032921")
//   - Placeholder versions containing "x" (e.g. "15.0.5415.xxxxxx", "5.64.x")
//   - Values without dots that are not parseable version numbers (e.g. "25060212643")
//   - Semicolon- or comma-separated compound versions (e.g. "3.0.6920.8954; 2.0.50727.8970"
//     used by .NET Framework products bundling multiple framework versions; .NET SDK
//     products split theirs per feature band in buildDotNetSDKCriterion instead)
//   - Release-candidate tags of the exact form "<dotted number> RC<digits>" (e.g.
//     "11.0 RC1", 2026-Sep) and Visual Studio Insiders tags "<dotted number> Insiders
//     <digits>" (e.g. "18.12 Insiders 3", 2026-Oct): the fix only exists in a
//     prerelease that the tag does not name as a version. Semver-style .NET
//     prereleases (e.g. "11.0.0-rc.2", 2026-Oct) are versions and are compared (see
//     dotnetPrereleaseRE). Other values containing a space or a hyphen are not skipped: on
//     version-compared products they have been recoverable typos (e.g. "96.0 1954.29")
//     or servicing builds (e.g. "5.0.6-servicing.21220.11"), which do not convert.
//     buildDetections keeps such a value as CVRF lists it in an unconverted criterion
//     with a warning (an Edge browser fix without a KB fails instead, in an entry
//     that requires customer action), and an overrideFixedBuild can give the fix a
//     comparable build
//
// The empty value is versionless too: CVRF gives no FixedBuild at all (e.g. "Release
// Notes" or "Click to Run" rows).
func isVersionlessFixedBuild(fixedBuild string) bool {
	return fixedBuild == "" || fixedBuild[0] < '0' || fixedBuild[0] > '9' || strings.Contains(fixedBuild, "x") || !strings.Contains(fixedBuild, ".") || strings.ContainsAny(fixedBuild, ";,") || releaseCandidateTagRE.MatchString(fixedBuild)
}

// isEdgeBrowserFamily reports whether productName starts as an Edge browser
// product does, under the prefixes productRangeType checks for an unlisted
// product: a listed browser product (isEdgeBrowserProduct), a listed tool or
// IE mode product, or one that productRangeType does not list yet.
func isEdgeBrowserFamily(productName string) bool {
	return strings.HasPrefix(productName, "Microsoft Edge (Chromium-based)") || strings.HasPrefix(productName, "Microsoft Edge for ")
}

// isEdgeBrowserProduct reports whether productName is a Microsoft Edge browser
// product, whose FixedBuild is an Edge version: Microsoft Edge (Chromium-based),
// its Extended Stable channel, and the platform products (Microsoft Edge for
// Windows/MAC/Linux, 2026-Aug~, and Microsoft Edge for Android/iOS), which use the
// same version scheme. The tool products, such as the Updater and IE Mode, are not.
func isEdgeBrowserProduct(productName string) bool {
	switch productName {
	case "Microsoft Edge (Chromium-based)",
		"Microsoft Edge (Chromium-based) Extended Stable",
		"Microsoft Edge for Windows",
		"Microsoft Edge for MAC",
		"Microsoft Edge for Linux",
		"Microsoft Edge for Android",
		"Microsoft Edge for iOS":
		return true
	default:
		return false
	}
}

// productRangeType returns the range type that the FixedBuild of productName is
// compared with. RangeTypeUnknown means the product is not version-compared: a tool,
// an extension, a mobile app, or a product outside the detection families below.
// A product in those families that has no mapping returns an error, to be
// classified: meanwhile the extractor keeps the build unconverted with a warning,
// except an Edge browser product's (see buildFixedBuildCriterion), and an
// override's build fails on it outright.
func productRangeType(productName string) (rangeTypes.RangeType, error) {
	if isEdgeBrowserProduct(productName) {
		return rangeTypes.RangeTypeMicrosoftEdge, nil
	}

	switch productName {
	// Microsoft Defender for Endpoint for Android
	case "Microsoft Defender for Endpoint for Android":
		return rangeTypes.RangeTypeMicrosoftDefenderAndroid, nil

	// Microsoft Defender for Endpoint for iOS
	case "Microsoft Defender for Endpoint for iOS":
		return rangeTypes.RangeTypeMicrosoftDefenderIOS, nil

	// Microsoft Defender for IoT
	case "Microsoft Defender for IoT":
		return rangeTypes.RangeTypeMicrosoftDefenderIoT, nil

	// Microsoft Defender for Endpoint for Linux
	case "Microsoft Defender for Endpoint for Linux":
		return rangeTypes.RangeTypeMicrosoftDefenderLinux, nil

	// Microsoft Defender for Endpoint for Mac
	case "Microsoft Defender for Endpoint for Mac":
		return rangeTypes.RangeTypeMicrosoftDefenderMac, nil

	// Microsoft Defender Security Intelligence Updates
	case "Microsoft Defender Security Intelligence Updates":
		return rangeTypes.RangeTypeMicrosoftDefenderSecurityIntelligence, nil

	// Microsoft Defender Antimalware Platform
	case "Microsoft Defender Antimalware Platform":
		return rangeTypes.RangeTypeMicrosoftDefenderWindows, nil

	// Microsoft Defender for Endpoint for Windows (FixedBuild is the Windows OS build number)
	case "Microsoft Defender for Endpoint for Windows on Windows 10 Version 1607 for 32-bit Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 1607 for x64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 1809 for 32-bit Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 1809 for ARM64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 1809 for x64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 1909 for 32-bit Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 1909 for ARM64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 1909 for x64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 20H2 for 32-bit Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 20H2 for ARM64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 21H1 for 32-bit Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 21H1 for ARM64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 21H1 for x64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 21H2 for 32-bit Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 21H2 for ARM64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 21H2 for x64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 22H2 for 32-bit Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 22H2 for ARM64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 Version 22H2 for x64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 for 32-bit Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 10 for x64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 11 Version 22H2 for ARM64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 11 Version 22H2 for x64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 11 Version 23H2 for ARM64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 11 Version 23H2 for x64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 11 Version 21H2 for ARM64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows 11 Version 21H2 for x64-based Systems",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2012",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2012 (Server Core installation)",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2012 R2",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2012 R2 (Server Core installation)",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2016",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2016 (Server Core installation)",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2019",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2019 (Server Core installation)",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2022",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2022 (Server Core installation)",
		"Microsoft Defender for Endpoint for Windows on Windows Server 2022, 23H2 Edition (Server Core installation)",
		"Microsoft Defender for Endpoint for Windows on Windows Server, Version 20H2 (Server Core installation)":
		return rangeTypes.RangeTypeMicrosoftWindows, nil

	// Microsoft Defender for Endpoint EDR sensor (FixedBuild is Windows-style version, e.g. "10.8047.22439")
	case "Microsoft Defender for Endpoint EDR sensor on Windows Server 2012 R2",
		"Microsoft Defender for Endpoint EDR sensor on Windows Server 2012 R2 (Server Core installation)",
		"Microsoft Defender for Endpoint EDR sensor on Windows Server 2016",
		"Microsoft Defender for Endpoint EDR sensor on Windows Server 2016 (Server Core installation)",
		"Microsoft Defender for Endpoint EDR sensor on Windows 11":
		return rangeTypes.RangeTypeMicrosoftWindows, nil

	// .NET Core / .NET 5+
	case ".NET 5.0",
		".NET 6.0",
		".NET 6.0 installed on Linux",
		".NET 6.0 installed on Mac OS",
		".NET 6.0 installed on Windows",
		".NET 7.0",
		".NET 8.0",
		".NET Core 2.1",
		".NET Core 3.1":
		return rangeTypes.RangeTypeMicrosoftDotNetCoreRuntime, nil

	// .NET SDK (buildDotNetSDKCriterion parses their FixedBuild). CVRF lists the
	// runtime under these names too; vendorFixProductName gives a Vendor Fix of these
	// or of the runtime names below the name its FixedBuild calls for.
	case ".NET 8.0 installed on Linux", ".NET 8.0 installed on Mac OS", ".NET 8.0 installed on Windows",
		".NET 9.0 installed on Linux", ".NET 9.0 installed on Mac OS", ".NET 9.0 installed on Windows",
		".NET 10.0 installed on Linux", ".NET 10.0 installed on Mac OS", ".NET 10.0 installed on Windows",
		".NET 11.0 installed on Linux", ".NET 11.0 installed on Mac OS", ".NET 11.0 installed on Windows":
		return rangeTypes.RangeTypeMicrosoftDotNetCoreSDK, nil

	// .NET runtime (see vendorFixProductName and validateFixedBuild)
	case ".NET 8.0 runtime installed on Linux",
		".NET 8.0 runtime installed on Mac OS",
		".NET 8.0 runtime installed on Windows",
		".NET 9.0 runtime installed on Linux",
		".NET 9.0 runtime installed on Mac OS",
		".NET 9.0 runtime installed on Windows",
		".NET 10.0 runtime installed on Linux",
		".NET 10.0 runtime installed on Mac OS",
		".NET 10.0 runtime installed on Windows",
		".NET 11.0 runtime installed on Linux",
		".NET 11.0 runtime installed on Mac OS",
		".NET 11.0 runtime installed on Windows":
		return rangeTypes.RangeTypeMicrosoftDotNetCoreRuntime, nil

	// Microsoft Edge (Chromium-based) in IE Mode (FixedBuild is the Windows OS build number)
	case "Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 1809 for 32-bit Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 1809 for ARM64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 1809 for x64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 1909 for 32-bit Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 1909 for ARM64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 1909 for x64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 2004 for 32-bit Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 2004 for ARM64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 2004 for x64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 20H2 for 32-bit Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 20H2 for ARM64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 21H1 for 32-bit Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 21H1 for ARM64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 10 Version 21H1 for x64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 11 Version 21H2 for ARM64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows 11 Version 21H2 for x64-based Systems",
		"Microsoft Edge (Chromium-based) in IE Mode on Windows Server 2019":
		return rangeTypes.RangeTypeMicrosoftWindows, nil

	// Microsoft Exchange Server
	case "Microsoft Exchange Server 2010 Service Pack 3",
		"Microsoft Exchange Server 2013 Cumulative Update 21",
		"Microsoft Exchange Server 2013 Cumulative Update 22",
		"Microsoft Exchange Server 2013 Cumulative Update 23",
		"Microsoft Exchange Server 2013 Service Pack 1",
		"Microsoft Exchange Server 2016 Cumulative Update 10",
		"Microsoft Exchange Server 2016 Cumulative Update 11",
		"Microsoft Exchange Server 2016 Cumulative Update 12",
		"Microsoft Exchange Server 2016 Cumulative Update 13",
		"Microsoft Exchange Server 2016 Cumulative Update 14",
		"Microsoft Exchange Server 2016 Cumulative Update 15",
		"Microsoft Exchange Server 2016 Cumulative Update 16",
		"Microsoft Exchange Server 2016 Cumulative Update 17",
		"Microsoft Exchange Server 2016 Cumulative Update 18",
		"Microsoft Exchange Server 2016 Cumulative Update 19",
		"Microsoft Exchange Server 2016 Cumulative Update 20",
		"Microsoft Exchange Server 2016 Cumulative Update 21",
		"Microsoft Exchange Server 2016 Cumulative Update 22",
		"Microsoft Exchange Server 2016 Cumulative Update 23",
		"Microsoft Exchange Server 2016 Cumulative Update 8",
		"Microsoft Exchange Server 2016 Cumulative Update 9",
		"Microsoft Exchange Server 2019",
		"Microsoft Exchange Server 2019 Cumulative Update 1",
		"Microsoft Exchange Server 2019 Cumulative Update 10",
		"Microsoft Exchange Server 2019 Cumulative Update 11",
		"Microsoft Exchange Server 2019 Cumulative Update 12",
		"Microsoft Exchange Server 2019 Cumulative Update 13",
		"Microsoft Exchange Server 2019 Cumulative Update 14",
		"Microsoft Exchange Server 2019 Cumulative Update 15",
		"Microsoft Exchange Server 2019 Cumulative Update 2",
		"Microsoft Exchange Server 2019 Cumulative Update 3",
		"Microsoft Exchange Server 2019 Cumulative Update 4",
		"Microsoft Exchange Server 2019 Cumulative Update 5",
		"Microsoft Exchange Server 2019 Cumulative Update 6",
		"Microsoft Exchange Server 2019 Cumulative Update 7",
		"Microsoft Exchange Server 2019 Cumulative Update 8",
		"Microsoft Exchange Server 2019 Cumulative Update 9",
		"Microsoft Exchange Server Subscription Edition CU1",
		"Microsoft Exchange Server Subscription Edition RTM":
		return rangeTypes.RangeTypeMicrosoftExchange, nil

	// Microsoft Office for Mac
	case "Microsoft Office 2019 for Mac",
		"Microsoft Office 365 for Mac",
		"Microsoft Office for Mac",
		"Microsoft Office LTSC for Mac 2021",
		"Microsoft Office LTSC for Mac 2024":
		return rangeTypes.RangeTypeMicrosoftOfficeMac, nil

	// Microsoft Office for Windows
	case "Microsoft Excel 2010 Service Pack 2 (32-bit editions)",
		"Microsoft Excel 2010 Service Pack 2 (64-bit editions)",
		"Microsoft Excel 2013 RT Service Pack 1",
		"Microsoft Excel 2013 Service Pack 1 (32-bit editions)",
		"Microsoft Excel 2013 Service Pack 1 (64-bit editions)",
		"Microsoft Excel 2016 (32-bit edition)",
		"Microsoft Excel 2016 (64-bit edition)",
		"Microsoft Excel 2016 Click-to-Run (C2R) for 32-bit editions",
		"Microsoft Excel 2016 Click-to-Run (C2R) for 64-bit editions",
		"Microsoft Office 2010 Service Pack 2 (32-bit editions)",
		"Microsoft Office 2010 Service Pack 2 (64-bit editions)",
		"Microsoft Office 2013 Click-to-Run (C2R) for 32-bit editions",
		"Microsoft Office 2013 Click-to-Run (C2R) for 64-bit editions",
		"Microsoft Office 2013 RT Service Pack 1",
		"Microsoft Office 2013 Service Pack 1 (32-bit editions)",
		"Microsoft Office 2013 Service Pack 1 (64-bit editions)",
		"Microsoft Office 2016 (32-bit edition)",
		"Microsoft Office 2016 (64-bit edition)",
		"Microsoft Office 2019 for 32-bit editions",
		"Microsoft Office 2019 for 64-bit editions",
		"Microsoft Office LTSC 2021 for 32-bit editions",
		"Microsoft Office LTSC 2021 for 64-bit editions",
		"Microsoft Office LTSC 2024 for 32-bit editions",
		"Microsoft Office LTSC 2024 for 64-bit editions",
		"Microsoft Office Web Apps 2013 Service Pack 1",
		"Microsoft Office Web Apps Server 2013 Service Pack 1",
		"Microsoft Outlook 2013 (32-bit editions)",
		"Microsoft Outlook 2013 (64-bit editions)",
		"Microsoft Outlook 2013 RT Service Pack 1",
		"Microsoft Outlook 2013 Service Pack 1 (32-bit editions)",
		"Microsoft Outlook 2013 Service Pack 1 (64-bit editions)",
		"Microsoft Outlook 2016 (32-bit edition)",
		"Microsoft Outlook 2016 (64-bit edition)",
		"Microsoft PowerPoint 2010 Service Pack 2 (32-bit editions)",
		"Microsoft PowerPoint 2010 Service Pack 2 (64-bit editions)",
		"Microsoft PowerPoint 2013 RT Service Pack 1",
		"Microsoft PowerPoint 2013 Service Pack 1 (32-bit editions)",
		"Microsoft PowerPoint 2013 Service Pack 1 (64-bit editions)",
		"Microsoft PowerPoint 2016 (32-bit edition)",
		"Microsoft PowerPoint 2016 (64-bit edition)",
		"Microsoft Word 2013 RT Service Pack 1",
		"Microsoft Word 2013 Service Pack 1 (32-bit editions)",
		"Microsoft Word 2013 Service Pack 1 (64-bit editions)",
		"Microsoft Word 2016 (32-bit edition)",
		"Microsoft Word 2016 (64-bit edition)",
		"Office Online Server":
		return rangeTypes.RangeTypeMicrosoftOfficeWindows, nil

	// Microsoft SharePoint
	case "Microsoft SharePoint Enterprise Server 2013 Service Pack 1",
		"Microsoft SharePoint Enterprise Server 2016",
		"Microsoft SharePoint Foundation 2013 Service Pack 1",
		"Microsoft SharePoint Server 2013 Service Pack 1",
		"Microsoft SharePoint Server 2016",
		"Microsoft SharePoint Server 2019",
		"Microsoft SharePoint Server Subscription Edition",
		"SharePoint Server Subscription Edition Language Pack":
		return rangeTypes.RangeTypeMicrosoftSharePoint, nil

	// Microsoft SQL Server
	case "Microsoft SQL Server 2008 R2 for 32-Bit Systems Service Pack 3 (QFE)",
		"Microsoft SQL Server 2008 R2 for x64-based Systems Service Pack 3 (QFE)",
		"Microsoft SQL Server 2008 for 32-bit Systems Service Pack 4 (QFE)",
		"Microsoft SQL Server 2008 for x64-based Systems Service Pack 4 (QFE)",
		"Microsoft SQL Server 2012 for 32-bit Systems Service Pack 4 (QFE)",
		"Microsoft SQL Server 2012 for x64-based Systems Service Pack 4 (QFE)",
		"Microsoft SQL Server 2014 Service Pack 3 for 32-bit Systems (CU 4)",
		"Microsoft SQL Server 2014 Service Pack 3 for 32-bit Systems (GDR)",
		"Microsoft SQL Server 2014 Service Pack 3 for x64-based Systems (CU 4)",
		"Microsoft SQL Server 2014 Service Pack 3 for x64-based Systems (GDR)",
		"Microsoft SQL Server 2016 for x64-based Systems Service Pack 2 (CU 17)",
		"Microsoft SQL Server 2016 for x64-based Systems Service Pack 2 (GDR)",
		"Microsoft SQL Server 2016 for x64-based Systems Service Pack 3 (GDR)",
		"Microsoft SQL Server 2016 for x64-based Systems Service Pack 3 Azure Connect Feature Pack",
		"Microsoft SQL Server 2017 for x64-based Systems (CU 29)",
		"Microsoft SQL Server 2017 for x64-based Systems (CU 31)",
		"Microsoft SQL Server 2017 for x64-based Systems (GDR)",
		"Microsoft SQL Server 2019 for x64-based Systems (CU 16)",
		"Microsoft SQL Server 2019 for x64-based Systems (CU 18)",
		"Microsoft SQL Server 2019 for x64-based Systems (CU 21)",
		"Microsoft SQL Server 2019 for x64-based Systems (CU 22)",
		"Microsoft SQL Server 2019 for x64-based Systems (CU 25)",
		"Microsoft SQL Server 2019 for x64-based Systems (CU 27)",
		"Microsoft SQL Server 2019 for x64-based Systems (CU 28)",
		"Microsoft SQL Server 2019 for x64-based Systems (CU 29)",
		"Microsoft SQL Server 2019 for x64-based Systems (CU 32)",
		"Microsoft SQL Server 2019 for x64-based Systems (GDR)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 10)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 12)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 13)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 14)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 15)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 19)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 20)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 21)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 22)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 23)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 24)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 25)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 26)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 5)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU 8)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU27)",
		"Microsoft SQL Server 2022 for x64-based Systems (CU28)",
		"Microsoft SQL Server 2022 for x64-based Systems (GDR)",
		"Microsoft SQL Server 2025 for x64-based Systems (CU2)",
		"Microsoft SQL Server 2025 for x64-based Systems (CU3)",
		"Microsoft SQL Server 2025 for x64-based Systems (CU4)",
		"Microsoft SQL Server 2025 for x64-based Systems (CU6)",
		"Microsoft SQL Server 2025 for x64-based Systems (CU8)",
		"Microsoft SQL Server 2025 for x64-based Systems (CU9)",
		"Microsoft SQL Server 2025 for x64-based Systems CU10", // 2026-Nov, the only spelling of CU10, without the parentheses
		"Microsoft SQL Server 2025 for x64-based Systems (CU11)",
		"Microsoft SQL Server 2025 for x64-based Systems (GDR)",
		"SQL Server 2019 for Linux Containers",
		"SQL Server Integration Services for Visual Studio 2019",
		"SQL Server Integration Services for Visual Studio 2022",
		"SQL Server Management Studio 20.2",
		"SQL Server Management Studio 22":
		return rangeTypes.RangeTypeMicrosoftSQLServer, nil

	// Microsoft Teams for Android
	case "Microsoft Teams for Android":
		return rangeTypes.RangeTypeMicrosoftTeamsAndroid, nil

	// Microsoft Teams (client)
	case "Microsoft Teams":
		return rangeTypes.RangeTypeMicrosoftTeamsClient, nil

	// Microsoft Teams for Desktop
	case "Microsoft Teams for Desktop":
		return rangeTypes.RangeTypeMicrosoftTeamsDesktop, nil

	// Microsoft Teams for iOS
	case "Microsoft Teams for iOS":
		return rangeTypes.RangeTypeMicrosoftTeamsIOS, nil

	// Microsoft Teams for Mac
	case "Microsoft Teams for Mac":
		return rangeTypes.RangeTypeMicrosoftTeamsMac, nil

	// Microsoft Visual Studio
	case "Microsoft Visual Studio 2012 Update 5",
		"Microsoft Visual Studio 2013 Update 5",
		"Microsoft Visual Studio 2015 Update 3",
		"Microsoft Visual Studio 2017 Version 15.9",
		"Microsoft Visual Studio 2019 Version 16.0",
		"Microsoft Visual Studio 2019 Version 16.10",
		"Microsoft Visual Studio 2019 Version 16.11",
		"Microsoft Visual Studio 2019 Version 16.4",
		"Microsoft Visual Studio 2019 Version 16.5",
		"Microsoft Visual Studio 2019 Version 16.6",
		"Microsoft Visual Studio 2019 Version 16.7",
		"Microsoft Visual Studio 2019 Version 16.8",
		"Microsoft Visual Studio 2019 Version 16.9",
		"Microsoft Visual Studio 2022 Version 17.0",
		"Microsoft Visual Studio 2022 Version 17.1",
		"Microsoft Visual Studio 2022 Version 17.10",
		"Microsoft Visual Studio 2022 Version 17.11",
		"Microsoft Visual Studio 2022 Version 17.12",
		"Microsoft Visual Studio 2022 Version 17.13",
		"Microsoft Visual Studio 2022 Version 17.14",
		"Microsoft Visual Studio 2022 Version 17.2",
		"Microsoft Visual Studio 2022 Version 17.3",
		"Microsoft Visual Studio 2022 Version 17.4",
		"Microsoft Visual Studio 2022 Version 17.5",
		"Microsoft Visual Studio 2022 Version 17.6",
		"Microsoft Visual Studio 2022 Version 17.7",
		"Microsoft Visual Studio 2022 Version 17.8",
		"Microsoft Visual Studio 2022 Version 17.9",
		"Microsoft Visual Studio 2026 Version 18.3",
		"Microsoft Visual Studio 2026 Version 18.4",
		"Microsoft Visual Studio 2026 Version 18.5",
		"Microsoft Visual Studio 2026 Version 18.6",
		"Microsoft Visual Studio 2026 Version 18.7",
		"Microsoft Visual Studio 2026 Version 18.8",
		"Microsoft Visual Studio 2026 Version 18.9",
		"Microsoft Visual Studio 2026 Version 18.10",
		"Microsoft Visual Studio 2026 Version 18.11",
		"Microsoft Visual Studio 2026 Version 18.12",
		"Microsoft Visual Studio 2026 Version 18.13":
		return rangeTypes.RangeTypeMicrosoftVisualStudio, nil

	// Visual Studio Code
	case "Visual Studio Code",
		"Visual Studio Code for Linux":
		return rangeTypes.RangeTypeMicrosoftVSCode, nil

	// Windows
	case "Windows 10 for 32-bit Systems",
		"Windows 10 for x64-based Systems",
		"Windows 10 HLK Version 20H2",
		"Windows 10 HLK Version 21H1",
		"Windows 10 HLK Version 21H2",
		"Windows 10 HLK Version 22H2",
		"Windows 10 Version 1511 for 32-bit Systems",
		"Windows 10 Version 1511 for x64-based Systems",
		"Windows 10 Version 1607 for 32-bit Systems",
		"Windows 10 Version 1607 for HoloLens",
		"Windows 10 Version 1607 for x64-based Systems",
		"Windows 10 Version 1703 for 32-bit Systems",
		"Windows 10 Version 1703 for x64-based Systems",
		"Windows 10 Version 1709 for 32-bit Systems",
		"Windows 10 Version 1709 for ARM64-based Systems",
		"Windows 10 Version 1709 for x64-based Systems",
		"Windows 10 Version 1803 for 32-bit Systems",
		"Windows 10 Version 1803 for ARM64-based Systems",
		"Windows 10 Version 1803 for x64-based Systems",
		"Windows 10 Version 1809 for 32-bit Systems",
		"Windows 10 Version 1809 for ARM64-based Systems",
		"Windows 10 Version 1809 for HoloLens",
		"Windows 10 Version 1809 for x64-based Systems",
		"Windows 10 Version 1903 for 32-bit Systems",
		"Windows 10 Version 1903 for ARM64-based Systems",
		"Windows 10 Version 1903 for HoloLens",
		"Windows 10 Version 1903 for x64-based Systems",
		"Windows 10 Version 1909 for 32-bit Systems",
		"Windows 10 Version 1909 for ARM64-based Systems",
		"Windows 10 Version 1909 for x64-based Systems",
		"Windows 10 Version 2004 for 32-bit Systems",
		"Windows 10 Version 2004 for ARM64-based Systems",
		"Windows 10 Version 2004 for HoloLens",
		"Windows 10 Version 2004 for x64-based Systems",
		"Windows 10 Version 20H2 for 32-bit Systems",
		"Windows 10 Version 20H2 for ARM64-based Systems",
		"Windows 10 Version 20H2 for x64-based Systems",
		"Windows 10 Version 21H1 for 32-bit Systems",
		"Windows 10 Version 21H1 for ARM64-based Systems",
		"Windows 10 Version 21H1 for x64-based Systems",
		"Windows 10 Version 21H2 for 32-bit Systems",
		"Windows 10 Version 21H2 for ARM64-based Systems",
		"Windows 10 Version 21H2 for x64-based Systems",
		"Windows 10 Version 22H2 for 32-bit Systems",
		"Windows 10 Version 22H2 for ARM64-based Systems",
		"Windows 10 Version 22H2 for x64-based Systems",
		"Windows 11 HLK 22H2",
		"Windows 11 HLK 23H2",
		"Windows 11 HLK 24H2",
		"Windows 11 Version 21H2 for ARM64-based Systems",
		"Windows 11 Version 21H2 for x64-based Systems",
		"Windows 11 Version 22H2 for ARM64-based Systems",
		"Windows 11 Version 22H2 for x64-based Systems",
		"Windows 11 Version 23H2 for ARM64-based Systems",
		"Windows 11 Version 23H2 for x64-based Systems",
		"Windows 11 Version 24H2 for ARM64-based Systems",
		"Windows 11 Version 24H2 for x64-based Systems",
		"Windows 11 Version 25H2 for ARM64-based Systems",
		"Windows 11 Version 25H2 for x64-based Systems",
		"Windows 11 Version 26H1 for ARM64-based Systems",
		"Windows 11 Version 26H1 for x64-based Systems",
		"Windows 11 Version 26H2 for ARM64-based Systems",
		"Windows 11 Version 26H2 for x64-based Systems",
		"Windows 7 for 32-bit Systems Service Pack 1",
		"Windows 7 for x64-based Systems Service Pack 1",
		"Windows 8.1 for 32-bit Systems",
		"Windows 8.1 for x64-based Systems",
		"Windows RT 8.1",
		"Windows Server 2008 for 32-bit Systems (Server Core installation)",
		"Windows Server 2008 for 32-bit Systems Service Pack 2",
		"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)",
		"Windows Server 2008 for Itanium-based Systems Service Pack 2",
		"Windows Server 2008 for x64-based Systems (Server Core installation)",
		"Windows Server 2008 for x64-based Systems Service Pack 2",
		"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)",
		"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1",
		"Windows Server 2008 R2 for x64-based Systems Service Pack 1",
		"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)",
		"Windows Server 2012",
		"Windows Server 2012 (Server Core installation)",
		"Windows Server 2012 R2",
		"Windows Server 2012 R2 (Server Core installation)",
		"Windows Server 2016",
		"Windows Server 2016 (Server Core installation)",
		"Windows Server 2019",
		"Windows Server 2019 (Server Core installation)",
		"Windows Server 2022",
		"Windows Server 2022 (Server Core installation)",
		"Windows Server 2022, 23H2 Edition (Server Core installation)",
		"Windows Server 2025",
		"Windows Server 2025 (Server Core installation)",
		"Windows Server, Version 1909 (Server Core installation)",
		"Windows Server, Version 1709 (Server Core installation)",
		"Windows Server, Version 1803 (Server Core installation)",
		"Windows Server, Version 1903 (Server Core installation)",
		"Windows Server, Version 2004 (Server Core installation)",
		"Windows Server, Version 20H2 (Server Core installation)":
		return rangeTypes.RangeTypeMicrosoftWindows, nil

	// Internet Explorer (FixedBuild is the Windows OS build number, not an IE-specific version)
	case "Internet Explorer 11 on Windows 10 Version 1607 for 32-bit Systems",
		"Internet Explorer 11 on Windows 10 Version 1607 for x64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 1803 for 32-bit Systems",
		"Internet Explorer 11 on Windows 10 Version 1803 for ARM64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 1803 for x64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 1809 for 32-bit Systems",
		"Internet Explorer 11 on Windows 10 Version 1809 for ARM64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 1809 for x64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 1903 for ARM64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 1903 for x64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 1909 for 32-bit Systems",
		"Internet Explorer 11 on Windows 10 Version 1909 for ARM64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 1909 for x64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 2004 for 32-bit Systems",
		"Internet Explorer 11 on Windows 10 Version 2004 for ARM64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 2004 for x64-based Systems",
		"Internet Explorer 11 on Windows 10 Version 20H2 for 32-bit Systems",
		"Internet Explorer 11 on Windows 10 Version 20H2 for ARM64-based Systems",
		"Internet Explorer 11 on Windows 10 for 32-bit Systems",
		"Internet Explorer 11 on Windows 10 for x64-based Systems",
		"Internet Explorer 11 on Windows 7 for 32-bit Systems Service Pack 1",
		"Internet Explorer 11 on Windows 7 for x64-based Systems Service Pack 1",
		"Internet Explorer 11 on Windows 8.1 for 32-bit Systems",
		"Internet Explorer 11 on Windows 8.1 for x64-based Systems",
		"Internet Explorer 11 on Windows RT 8.1",
		"Internet Explorer 11 on Windows Server 2008 R2 for x64-based Systems Service Pack 1",
		"Internet Explorer 11 on Windows Server 2012",
		"Internet Explorer 11 on Windows Server 2012 R2",
		"Internet Explorer 11 on Windows Server 2016",
		"Internet Explorer 11 on Windows Server 2019",
		"Internet Explorer 9 on Windows Server 2008 for 32-bit Systems Service Pack 2",
		"Internet Explorer 9 on Windows Server 2008 for x64-based Systems Service Pack 2":
		return rangeTypes.RangeTypeMicrosoftWindows, nil

	// Products that match detection prefixes but don't need FixedBuild validation.
	// These are tools, extensions, mobile apps, or products whose FixedBuild format
	// doesn't match the category's version parser.
	case ".NET Education Bundle SDK Install Tool",
		".NET Install Tool for Extension Authors",
		".NET source-build Linux tarballs (all archive types)",
		"Microsoft Defender for Identity",
		"Microsoft Edge (Chromium-based) Updater",
		"Microsoft Office Deployment Tool",
		"Microsoft Office for Android",
		"Microsoft Office for Universal",
		"Microsoft Office for iOS",
		"Microsoft Outlook 2016 for Mac",
		"Microsoft Teams SDK on @microsoft/teams-ai (NPM)",
		"Microsoft Teams SDK on @microsoft/teams (NPM)",
		"Microsoft Teams SDK on Microsoft.Teams.AI (NuGet)",
		"Microsoft Teams SDK on Microsoft.Teams.Apps (NuGet)",
		"Microsoft Teams SDK on microsoft-teams-apps (PyPI)",
		"Microsoft Teams SDK on teams-ai (PyPI)",
		"SQL Server backend for Django",
		"Teams Panels",
		"Teams Phones",
		"Teams for D365 Guides Hololens",
		"Teams for D365 Remote Assist HoloLens",
		"Visual Studio Code - GitHub Pull Requests and Issues Extension",
		"Visual Studio Code - JS Debug Extension",
		"Visual Studio Code - Kubernetes Tools",
		"Visual Studio Code - Live Preview extension",
		"Visual Studio Code - MSSQL Extension",
		"Visual Studio Code Remote - Containers Extension",
		"Visual Studio Code Remote - SSH Extension",
		"Visual Studio Code WSL Extension":
		return rangeTypes.RangeTypeUnknown, nil

	default:
		// Detect new products that likely need validation but aren't explicitly listed above.
		for _, prefix := range []string{
			".NET ",
			"Microsoft Defender ",
			"Windows Defender ",
			"Microsoft Edge (Chromium-based)",
			"Microsoft Edge for ",
			"Microsoft Exchange Server",
			"Microsoft Office ",
			"Office Online Server",
			"Microsoft Excel 20",
			"Microsoft Outlook 20",
			"Microsoft PowerPoint 20",
			"Microsoft Word 20",
			"Microsoft SharePoint",
			"SharePoint ",
			"Microsoft SQL Server 20",
			"SQL Server ",
			"Microsoft Teams ",
			"Teams ",
			"Microsoft Visual Studio 20",
			"Visual Studio Code",
			"Internet Explorer ",
			"Windows 7 ",
			"Windows 8",
			"Windows 10 ",
			"Windows 11 ",
			"Windows Server ",
			"Windows Server,",
			"Windows RT ",
		} {
			if strings.HasPrefix(productName, prefix) {
				return rangeTypes.RangeTypeUnknown, errors.Errorf("unknown product %q (matches prefix %q) not listed in productRangeType, please add it", productName, prefix)
			}
		}
		return rangeTypes.RangeTypeUnknown, nil
	}
}

var errUnhandledFixedBuildRangeType = errors.New("no validator for FixedBuild range type")

// validateFixedBuild parses fixedBuild with the comparator of rt, so that a value
// the range type cannot compare never reaches a version criterion.
func validateFixedBuild(rt rangeTypes.RangeType, productName, fixedBuild string) error {
	switch rt {
	case rangeTypes.RangeTypeMicrosoftDefenderAndroid:
		if _, err := defenderandroidversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "defenderandroidversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftDefenderIOS:
		if _, err := defenderiosversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "defenderiosversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftDefenderIoT:
		if _, err := defenderiotversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "defenderiotversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftDefenderLinux:
		if _, err := defenderlinuxversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "defenderlinuxversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftDefenderMac:
		if _, err := defendermacversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "defendermacversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftDefenderSecurityIntelligence:
		if _, err := defendersiversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "defendersiversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftDefenderWindows:
		if _, err := defenderwindowsversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "defenderwindowsversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftDotNetCoreRuntime:
		v, err := dotnetcoreruntimeversion.NewVersion(fixedBuild)
		if err != nil {
			return errors.Wrap(err, "dotnetcoreruntimeversion.NewVersion")
		}
		if v.Prerelease != "" && !dotnetPrereleaseRE.MatchString(v.Prerelease) {
			return errors.Errorf("unexpected .NET runtime prerelease. expected: %q, actual: %q", dotnetPrereleaseRE.String(), fixedBuild)
		}
		// .NET 8.0-11.0 runtime (".NET X runtime installed on <OS>"). An SDK feature band
		// here (e.g. "10.0.402") would make every runtime fall below it.
		// vendorFixProductName gives a Vendor Fix with one the SDK name, so it comes
		// from an override on the runtime name (overrideFixedBuild,
		// overrideAddProduct), which should be on the SDK name instead.
		if strings.Contains(productName, " runtime installed on ") {
			if _, err := dotnetcoresdkversion.NewVersion(fixedBuild); err == nil {
				return errors.Errorf("unexpected .NET runtime version. expected: %q, actual: %q", "a runtime version, not an SDK feature band", fixedBuild)
			}
		}
	case rangeTypes.RangeTypeMicrosoftEdge:
		if _, err := edgeversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "edgeversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftExchange:
		if _, err := exchangeversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "exchangeversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftOfficeMac:
		if _, err := officemacversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "officemacversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftOfficeWindows:
		if _, err := officewindowsversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "officewindowsversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftSharePoint:
		if _, err := sharepointversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "sharepointversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftSQLServer:
		if _, err := sqlserverversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "sqlserverversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftTeamsAndroid:
		if _, err := teamsandroidversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "teamsandroidversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftTeamsClient:
		if _, err := teamsclientversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "teamsclientversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftTeamsDesktop:
		if _, err := teamsdesktopversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "teamsdesktopversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftTeamsIOS:
		if _, err := teamsiosversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "teamsiosversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftTeamsMac:
		if _, err := teamsmacversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "teamsmacversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftVisualStudio:
		if _, err := visualstudioversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "visualstudioversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftVSCode:
		if _, err := vscodeversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "vscodeversion.NewVersion")
		}
	case rangeTypes.RangeTypeMicrosoftWindows:
		if _, err := windowsversion.NewVersion(fixedBuild); err != nil {
			return errors.Wrap(err, "windowsversion.NewVersion")
		}
	default:
		// The .NET SDK range type is built by buildDotNetSDKCriterion, which parses its
		// own values.
		return errors.Wrapf(errUnhandledFixedBuildRangeType, "unexpected range type %q", rt)
	}
	return nil
}

// buildUnconvertedCriterion builds the criterion of a Vendor Fix that yields neither
// a KB nor a fixed build criterion (see newUnconvertedCriterion), whatever the
// product. A FixedBuild that does not convert (fixedBuildConversionError) is
// not one of these: its callers record it with newUnconvertedCriterion, so the
// classification error below is a safeguard that a FixedBuild naming a version
// on an unknown product never reaches. It covers a version-compared product
// whose FixedBuild names no version (see
// isVersionlessFixedBuild), e.g. Office Click-to-Run's
// "https://aka.ms/OfficeSecurityReleases", "Release Notes" rows without a
// FixedBuild, or a prerelease tag such as "11.0 RC1" or "18.12 Insiders 3", or one
// without a range type (RangeTypeUnknown), e.g. ChakraCore's "Commit" rows.
//
// fixedBuild is the FixedBuild after the overrides (see applyOverrides), which
// classifies the fix; listedFixedBuild is the one CVRF lists, which the criterion
// keeps as published. It gives none for a .NET SDK feature band that covers no
// released band (see buildDotNetSDKCriterion). A Vendor Fix whose FixedBuild an
// overrideNoFixedBuild dropped (the FixedBuild is known wrong, e.g. "1.000" for
// Windows Server 2012 R2) gets none either: its callers skip it.
func buildUnconvertedCriterion(cveID, productName, fixedBuild, listedFixedBuild, description, url string) (*criterionTypes.Criterion, error) {
	fixedBuild = cleanFixedBuild(fixedBuild)
	if !isVersionlessFixedBuild(fixedBuild) {
		rt, err := productRangeType(productName)
		if err != nil {
			return nil, errors.Wrapf(err, "classify %s (%s)", cveID, productName)
		}
		if rt == rangeTypes.RangeTypeMicrosoftDotNetCoreSDK {
			return nil, nil
		}
	}

	// The FixedBuild as CVRF publishes it: cleanFixedBuild serves the
	// classification above only.
	return newUnconvertedCriterion(productName, listedFixedBuild, description, url), nil
}

// newUnconvertedCriterion returns a version criterion whose Affected is unconverted
// (RangeTypeUnconverted): CVRF lists the product for the CVE, but gives nothing a
// version range can be derived from. It keeps what CVRF gives as published, so that
// a reader of the data finds what was not converted, and takes no part in detection
// (an unconverted Affected accepts no version).
func newUnconvertedCriterion(productName, fixed, description, url string) *criterionTypes.Criterion {
	return &criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeVersion,
		Version: &vcTypes.Criterion{
			Vulnerable: true,
			FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
			Package: criterionpackageTypes.Package{
				Type:   criterionpackageTypes.PackageTypeBinary,
				Binary: &binaryTypes.Package{Name: productName},
			},
			Affected: &affectedTypes.Affected{
				Type: rangeTypes.RangeTypeUnconverted,
				Published: &affectedTypes.Published{
					Fixed:       strings.TrimSpace(fixed),
					Description: strings.TrimSpace(description),
					URL:         strings.TrimSpace(url),
				},
			},
		},
	}
}

func buildKBCriterion(product, kbID string) *criterionTypes.Criterion {
	if !isAllDigits(kbID) {
		return nil
	}
	return &criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeKB,
		KB:   &kbcTypes.Criterion{Product: product, KBID: kbID},
	}
}

// kbCumulativeTwins maps (CVRF product name, source KB) pairs to the
// chain-bearing twin KB (Cumulative Update / Security Monthly Quality
// Rollup) of a chain-less Delta Update / Security Only Quality Update.
//
// CVRF Vendor Fix Remediations from 2017-2020 sometimes list only the
// chain-less variant whose MSUC entry has empty supersedes/supersededby
// chains. vuls2's backward-supersedes walk cannot then prove coverage from
// a host's applied LCU/Rollup, causing FPs even though the host is patched.
// Adding the twin KB as an additional KB criterion lets the supersession
// chain resolve.
//
// The product name is part of the key so each entry is exact-match and
// self-validating: no fuzzy/substring matching is performed at lookup time.
// Entries are generated from observed CVRF (productName, KBID) tuples, normalized
// via microsoftutil.NormalizeProductName.
var kbCumulativeTwins = map[[2]string]string{
	// 2017-May (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1607 for 32-bit Systems", "4019472"}:               "4023680",
	{"Internet Explorer 11 on Windows 10 Version 1607 for x64-based Systems", "4019472"}:            "4023680",
	{"Internet Explorer 11 on Windows Server 2016", "4019472"}:                                      "4023680",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1607 for 32-bit Systems", "4019472"}:       "4023680",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1607 for x64-based Systems", "4019472"}:    "4023680",
	{"Microsoft .NET Framework 3.5 on Windows Server 2016", "4019472"}:                              "4023680",
	{"Microsoft .NET Framework 3.5 on Windows Server 2016 (Server Core installation)", "4019472"}:   "4023680",
	{"Microsoft .NET Framework 4.6.2 on Windows 10 Version 1607 for 32-bit Systems", "4019472"}:     "4023680",
	{"Microsoft .NET Framework 4.6.2 on Windows 10 Version 1607 for x64-based Systems", "4019472"}:  "4023680",
	{"Microsoft .NET Framework 4.6.2 on Windows Server 2016", "4019472"}:                            "4023680",
	{"Microsoft .NET Framework 4.6.2 on Windows Server 2016 (Server Core installation)", "4019472"}: "4023680",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for 32-bit Systems", "4019472"}:    "4023680",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for x64-based Systems", "4019472"}: "4023680",
	{"Windows 10 Version 1607 for 32-bit Systems", "4019472"}:                                       "4023680",
	{"Windows 10 Version 1607 for x64-based Systems", "4019472"}:                                    "4023680",
	{"Windows Server 2016", "4019472"}:                                                              "4023680",
	{"Windows Server 2016 (Server Core installation)", "4019472"}:                                   "4023680",

	// 2017-May (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "4019213"}:                                                         "4019215",
	{"Windows 8.1 for x64-based Systems", "4019213"}:                                                      "4019215",
	{"Windows Server 2012 R2", "4019213"}:                                                                 "4019215",
	{"Windows Server 2012 R2 (Server Core installation)", "4019213"}:                                      "4019215",
	{"Windows Server 2012", "4019214"}:                                                                    "4019216",
	{"Windows Server 2012 (Server Core installation)", "4019214"}:                                         "4019216",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4019263"}:                                            "4019264",
	{"Windows 7 for x64-based Systems Service Pack 1", "4019263"}:                                         "4019264",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4019263"}:                        "4019264",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4019263"}:                            "4019264",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4019263"}: "4019264",

	// 2017-Jun (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4022722"}:                                            "4022719",
	{"Windows 7 for x64-based Systems Service Pack 1", "4022722"}:                                         "4022719",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4022722"}:                        "4022719",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4022722"}:                            "4022719",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4022722"}: "4022719",
	{"Windows Server 2012", "4022718"}:                                                                    "4022724",
	{"Windows Server 2012 (Server Core installation)", "4022718"}:                                         "4022724",
	{"Windows 8.1 for 32-bit Systems", "4022717"}:                                                         "4022726",
	{"Windows 8.1 for x64-based Systems", "4022717"}:                                                      "4022726",
	{"Windows Server 2012 R2", "4022717"}:                                                                 "4022726",
	{"Windows Server 2012 R2 (Server Core installation)", "4022717"}:                                      "4022726",

	// 2017-Jul (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "4025343"}:                                                                    "4025331",
	{"Windows Server 2012 (Server Core installation)", "4025343"}:                                         "4025331",
	{"Windows 8.1 for 32-bit Systems", "4025333"}:                                                         "4025336",
	{"Windows 8.1 for x64-based Systems", "4025333"}:                                                      "4025336",
	{"Windows Server 2012 R2", "4025333"}:                                                                 "4025336",
	{"Windows Server 2012 R2 (Server Core installation)", "4025333"}:                                      "4025336",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4025337"}:                                            "4025341",
	{"Windows 7 for x64-based Systems Service Pack 1", "4025337"}:                                         "4025341",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4025337"}:                        "4025341",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4025337"}:                            "4025341",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4025337"}: "4025341",

	// 2017-Aug (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1607 for 32-bit Systems", "4034658"}:               "4039396",
	{"Internet Explorer 11 on Windows 10 Version 1607 for x64-based Systems", "4034658"}:            "4039396",
	{"Internet Explorer 11 on Windows Server 2016", "4034658"}:                                      "4039396",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for 32-bit Systems", "4034658"}:    "4039396",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for x64-based Systems", "4034658"}: "4039396",
	{"Microsoft Edge (EdgeHTML-based) on Windows Server 2016", "4034658"}:                           "4039396",
	{"Windows 10 Version 1607 for 32-bit Systems", "4034658"}:                                       "4039396",
	{"Windows 10 Version 1607 for x64-based Systems", "4034658"}:                                    "4039396",
	{"Windows Server 2016", "4034658"}:                                                              "4039396",
	{"Windows Server 2016 (Server Core installation)", "4034658"}:                                   "4039396",

	// 2017-Aug (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4034679"}:                                            "4034664",
	{"Windows 7 for x64-based Systems Service Pack 1", "4034679"}:                                         "4034664",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4034679"}:                        "4034664",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4034679"}:                            "4034664",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4034679"}: "4034664",
	{"Windows Server 2012", "4034666"}:                                                                    "4034665",
	{"Windows Server 2012 (Server Core installation)", "4034666"}:                                         "4034665",
	{"Windows 8.1 for 32-bit Systems", "4034672"}:                                                         "4034681",
	{"Windows 8.1 for x64-based Systems", "4034672"}:                                                      "4034681",
	{"Windows Server 2012 R2", "4034672"}:                                                                 "4034681",
	{"Windows Server 2012 R2 (Server Core installation)", "4034672"}:                                      "4034681",

	// 2017-Sep (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4038779"}:                                            "4038777",
	{"Windows 7 for x64-based Systems Service Pack 1", "4038779"}:                                         "4038777",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4038779"}:                        "4038777",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4038779"}:                            "4038777",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4038779"}: "4038777",
	{"Windows 8.1 for 32-bit Systems", "4038793"}:                                                         "4038792",
	{"Windows 8.1 for x64-based Systems", "4038793"}:                                                      "4038792",
	{"Windows Server 2012 R2", "4038793"}:                                                                 "4038792",
	{"Windows Server 2012 R2 (Server Core installation)", "4038793"}:                                      "4038792",
	{"Windows Server 2012", "4038786"}:                                                                    "4038799",
	{"Windows Server 2012 (Server Core installation)", "4038786"}:                                         "4038799",

	// 2017-Oct (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4041678"}:                                            "4041681",
	{"Windows 7 for x64-based Systems Service Pack 1", "4041678"}:                                         "4041681",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4041678"}:                        "4041681",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4041678"}:                            "4041681",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4041678"}: "4041681",
	{"Windows Server 2012", "4041679"}:                                                                    "4041690",
	{"Windows Server 2012 (Server Core installation)", "4041679"}:                                         "4041690",
	{"Windows 8.1 for 32-bit Systems", "4041687"}:                                                         "4041693",
	{"Windows 8.1 for x64-based Systems", "4041687"}:                                                      "4041693",
	{"Windows Server 2012 R2", "4041687"}:                                                                 "4041693",
	{"Windows Server 2012 R2 (Server Core installation)", "4041687"}:                                      "4041693",

	// 2017-Nov (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4048955"}:               "4051963",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4048955"}:            "4051963",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4048955"}:    "4051963",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4048955"}: "4051963",
	{"Windows 10 Version 1709 for 32-bit Systems", "4048955"}:                                       "4051963",
	{"Windows 10 Version 1709 for x64-based Systems", "4048955"}:                                    "4051963",
	{"Windows Server, Version 1709 (Server Core installation)", "4048955"}:                          "4051963",

	// 2017-Nov (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4048960"}:                                            "4048957",
	{"Windows 7 for x64-based Systems Service Pack 1", "4048960"}:                                         "4048957",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4048960"}:                        "4048957",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4048960"}:                            "4048957",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4048960"}: "4048957",
	{"Windows 8.1 for 32-bit Systems", "4048961"}:                                                         "4048958",
	{"Windows 8.1 for x64-based Systems", "4048961"}:                                                      "4048958",
	{"Windows Server 2012 R2", "4048961"}:                                                                 "4048958",
	{"Windows Server 2012 R2 (Server Core installation)", "4048961"}:                                      "4048958",
	{"Windows Server 2012", "4048962"}:                                                                    "4048959",
	{"Windows Server 2012 (Server Core installation)", "4048962"}:                                         "4048959",

	// 2017-Dec (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4054521"}:                                            "4054518",
	{"Windows 7 for x64-based Systems Service Pack 1", "4054521"}:                                         "4054518",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4054521"}:                        "4054518",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4054521"}:                            "4054518",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4054521"}: "4054518",
	{"Windows 8.1 for 32-bit Systems", "4054522"}:                                                         "4054519",
	{"Windows 8.1 for x64-based Systems", "4054522"}:                                                      "4054519",
	{"Windows Server 2012 R2", "4054522"}:                                                                 "4054519",
	{"Windows Server 2012 R2 (Server Core installation)", "4054522"}:                                      "4054519",
	{"Windows Server 2012", "4054523"}:                                                                    "4054520",
	{"Windows Server 2012 (Server Core installation)", "4054523"}:                                         "4054520",

	// 2018-Jan (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4056897"}:                                            "4056894",
	{"Windows 7 for x64-based Systems Service Pack 1", "4056897"}:                                         "4056894",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4056897"}:                        "4056894",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4056897"}:                            "4056894",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4056897"}: "4056894",
	{"Windows 8.1 for 32-bit Systems", "4056898"}:                                                         "4056895",
	{"Windows 8.1 for x64-based Systems", "4056898"}:                                                      "4056895",
	{"Windows Server 2012 R2", "4056898"}:                                                                 "4056895",
	{"Windows Server 2012 R2 (Server Core installation)", "4056898"}:                                      "4056895",
	{"Windows Server 2012", "4056899"}:                                                                    "4056896",
	{"Windows Server 2012 (Server Core installation)", "4056899"}:                                         "4056896",

	// 2018-Feb (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "4074589"}:                                                                    "4074593",
	{"Windows Server 2012 (Server Core installation)", "4074589"}:                                         "4074593",
	{"Windows 8.1 for 32-bit Systems", "4074597"}:                                                         "4074594",
	{"Windows 8.1 for x64-based Systems", "4074597"}:                                                      "4074594",
	{"Windows Server 2012 R2", "4074597"}:                                                                 "4074594",
	{"Windows Server 2012 R2 (Server Core installation)", "4074597"}:                                      "4074594",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4074587"}:                                            "4074598",
	{"Windows 7 for x64-based Systems Service Pack 1", "4074587"}:                                         "4074598",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4074587"}:                        "4074598",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4074587"}:                            "4074598",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4074587"}: "4074598",

	// 2018-Mar (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4088878"}:                                            "4088875",
	{"Windows 7 for x64-based Systems Service Pack 1", "4088878"}:                                         "4088875",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4088878"}:                        "4088875",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4088878"}:                            "4088875",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4088878"}: "4088875",
	{"Windows 8.1 for 32-bit Systems", "4088879"}:                                                         "4088876",
	{"Windows 8.1 for x64-based Systems", "4088879"}:                                                      "4088876",
	{"Windows Server 2012 R2", "4088879"}:                                                                 "4088876",
	{"Windows Server 2012 R2 (Server Core installation)", "4088879"}:                                      "4088876",
	{"Windows Server 2012", "4088880"}:                                                                    "4088877",
	{"Windows Server 2012 (Server Core installation)", "4088880"}:                                         "4088877",

	// 2018-Apr (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4093112"}:               "4093105",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4093112"}:            "4093105",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4093112"}:    "4093105",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4093112"}: "4093105",
	{"Windows 10 Version 1709 for 32-bit Systems", "4093112"}:                                       "4093105",
	{"Windows 10 Version 1709 for x64-based Systems", "4093112"}:                                    "4093105",
	{"Windows Server, Version 1709 (Server Core installation)", "4093112"}:                          "4093105",
	{"Internet Explorer 11 on Windows 10 Version 1607 for 32-bit Systems", "4093119"}:               "4093120",
	{"Internet Explorer 11 on Windows 10 Version 1607 for x64-based Systems", "4093119"}:            "4093120",
	{"Internet Explorer 11 on Windows Server 2016", "4093119"}:                                      "4093120",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for 32-bit Systems", "4093119"}:    "4093120",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for x64-based Systems", "4093119"}: "4093120",
	{"Microsoft Edge (EdgeHTML-based) on Windows Server 2016", "4093119"}:                           "4093120",
	{"Windows 10 Version 1607 for 32-bit Systems", "4093119"}:                                       "4093120",
	{"Windows 10 Version 1607 for x64-based Systems", "4093119"}:                                    "4093120",
	{"Windows Server 2016", "4093119"}:                                                              "4093120",
	{"Windows Server 2016 (Server Core installation)", "4093119"}:                                   "4093120",

	// 2018-Apr (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "4093115"}:                                                         "4093114",
	{"Windows 8.1 for x64-based Systems", "4093115"}:                                                      "4093114",
	{"Windows Server 2012 R2", "4093115"}:                                                                 "4093114",
	{"Windows Server 2012 R2 (Server Core installation)", "4093115"}:                                      "4093114",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4093108"}:                                            "4093118",
	{"Windows 7 for x64-based Systems Service Pack 1", "4093108"}:                                         "4093118",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4093108"}:                        "4093118",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4093108"}:                            "4093118",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4093108"}: "4093118",
	{"Windows Server 2012", "4093122"}:                                                                    "4093123",
	{"Windows Server 2012 (Server Core installation)", "4093122"}:                                         "4093123",

	// 2018-May (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4103727"}:                         "4103714",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4103727"}:                      "4103714",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for 32-bit Systems", "4103727"}:                 "4103714",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for x64-based Systems", "4103727"}:              "4103714",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1709 (Server Core installation)", "4103727"}:    "4103714",
	{"Microsoft .NET Framework 4.7.1 on Windows 10 Version 1709 for 32-bit Systems", "4103727"}:               "4103714",
	{"Microsoft .NET Framework 4.7.1 on Windows 10 Version 1709 for x64-based Systems", "4103727"}:            "4103714",
	{"Microsoft .NET Framework 4.7.1 on Windows Server, Version 1709 (Server Core installation)", "4103727"}:  "4103714",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4103727"}:              "4103714",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4103727"}:           "4103714",
	{"Windows 10 Version 1709 for 32-bit Systems", "4103727"}:                                                 "4103714",
	{"Windows 10 Version 1709 for x64-based Systems", "4103727"}:                                              "4103714",
	{"Windows Server, Version 1709 (Server Core installation)", "4103727"}:                                    "4103714",
	{"Internet Explorer 11 on Windows 10 Version 1607 for 32-bit Systems", "4103723"}:                         "4103720",
	{"Internet Explorer 11 on Windows 10 Version 1607 for x64-based Systems", "4103723"}:                      "4103720",
	{"Internet Explorer 11 on Windows Server 2016", "4103723"}:                                                "4103720",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1607 for 32-bit Systems", "4103723"}:                 "4103720",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1607 for x64-based Systems", "4103723"}:              "4103720",
	{"Microsoft .NET Framework 3.5 on Windows Server 2016", "4103723"}:                                        "4103720",
	{"Microsoft .NET Framework 3.5 on Windows Server 2016 (Server Core installation)", "4103723"}:             "4103720",
	{"Microsoft .NET Framework 4.6.2/4.7/4.7.1 on Windows 10 Version 1607 for 32-bit Systems", "4103723"}:     "4103720",
	{"Microsoft .NET Framework 4.6.2/4.7/4.7.1 on Windows 10 Version 1607 for x64-based Systems", "4103723"}:  "4103720",
	{"Microsoft .NET Framework 4.6.2/4.7/4.7.1 on Windows Server 2016", "4103723"}:                            "4103720",
	{"Microsoft .NET Framework 4.6.2/4.7/4.7.1 on Windows Server 2016 (Server Core installation)", "4103723"}: "4103720",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for 32-bit Systems", "4103723"}:              "4103720",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for x64-based Systems", "4103723"}:           "4103720",
	{"Microsoft Edge (EdgeHTML-based) on Windows Server 2016", "4103723"}:                                     "4103720",
	{"Windows 10 Version 1607 for 32-bit Systems", "4103723"}:                                                 "4103720",
	{"Windows 10 Version 1607 for x64-based Systems", "4103723"}:                                              "4103720",
	{"Windows Server 2016", "4103723"}:                                                                        "4103720",
	{"Windows Server 2016 (Server Core installation)", "4103723"}:                                             "4103720",

	// 2018-May (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4103712"}:                                            "4103718",
	{"Windows 7 for x64-based Systems Service Pack 1", "4103712"}:                                         "4103718",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4103712"}:                        "4103718",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4103712"}:                            "4103718",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4103712"}: "4103718",
	{"Windows 8.1 for 32-bit Systems", "4103715"}:                                                         "4103725",
	{"Windows 8.1 for x64-based Systems", "4103715"}:                                                      "4103725",
	{"Windows Server 2012 R2", "4103715"}:                                                                 "4103725",
	{"Windows Server 2012 R2 (Server Core installation)", "4103715"}:                                      "4103725",
	{"Windows Server 2012", "4103726"}:                                                                    "4103730",
	{"Windows Server 2012 (Server Core installation)", "4103726"}:                                         "4103730",

	// 2018-Jun (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4284819"}:               "4284822",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4284819"}:            "4284822",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4284819"}:    "4284822",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4284819"}: "4284822",
	{"Windows 10 Version 1709 for 32-bit Systems", "4284819"}:                                       "4284822",
	{"Windows 10 Version 1709 for x64-based Systems", "4284819"}:                                    "4284822",
	{"Windows Server, Version 1709 (Server Core installation)", "4284819"}:                          "4284822",
	{"Internet Explorer 11 on Windows 10 Version 1803 for 32-bit Systems", "4284835"}:               "4338548",
	{"Internet Explorer 11 on Windows 10 Version 1803 for x64-based Systems", "4284835"}:            "4338548",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for 32-bit Systems", "4284835"}:    "4338548",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for x64-based Systems", "4284835"}: "4338548",
	{"Windows 10 Version 1803 for 32-bit Systems", "4284835"}:                                       "4338548",
	{"Windows 10 Version 1803 for x64-based Systems", "4284835"}:                                    "4338548",
	{"Windows Server, Version 1803 (Server Core installation)", "4284835"}:                          "4338548",

	// 2018-Jun (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "4284878"}:                                                         "4284815",
	{"Windows 8.1 for x64-based Systems", "4284878"}:                                                      "4284815",
	{"Windows Server 2012 R2", "4284878"}:                                                                 "4284815",
	{"Windows Server 2012 R2 (Server Core installation)", "4284878"}:                                      "4284815",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4284867"}:                                            "4284826",
	{"Windows 7 for x64-based Systems Service Pack 1", "4284867"}:                                         "4284826",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4284867"}:                        "4284826",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4284867"}:                            "4284826",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4284867"}: "4284826",
	{"Windows Server 2012", "4284846"}:                                                                    "4284855",
	{"Windows Server 2012 (Server Core installation)", "4284846"}:                                         "4284855",

	// 2018-Jul (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4338825"}:                               "4338817",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4338825"}:                            "4338817",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for 32-bit Systems", "4338825"}:                       "4338817",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for x64-based Systems", "4338825"}:                    "4338817",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1709 (Server Core installation)", "4338825"}:          "4338817",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for 32-bit Systems", "4338825"}:               "4338817",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for x64-based Systems", "4338825"}:            "4338817",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows Server, Version 1709 (Server Core installation)", "4338825"}:  "4338817",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1709 for 32-bit Systems", "4338825"}:                     "4338817",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1709 for x64-based Systems", "4338825"}:                  "4338817",
	{"Microsoft .NET Framework 4.7.2 on Windows Server, Version 1709 (Server Core installation)", "4338825"}:        "4338817",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4338825"}:                    "4338817",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4338825"}:                 "4338817",
	{"Windows 10 Version 1709 for 32-bit Systems", "4338825"}:                                                       "4338817",
	{"Windows 10 Version 1709 for x64-based Systems", "4338825"}:                                                    "4338817",
	{"Windows Server, Version 1709 (Server Core installation)", "4338825"}:                                          "4338817",
	{"Internet Explorer 11 on Windows 10 Version 1803 for 32-bit Systems", "4338819"}:                               "4345421",
	{"Internet Explorer 11 on Windows 10 Version 1803 for x64-based Systems", "4338819"}:                            "4345421",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for 32-bit Systems", "4338819"}:                       "4345421",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for x64-based Systems", "4338819"}:                    "4345421",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1803 (Server Core installation)", "4338819"}:          "4345421",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for 32-bit Systems", "4338819"}:                     "4345421",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for x64-based Systems", "4338819"}:                  "4345421",
	{"Microsoft .NET Framework 4.7.2 on Windows Server, Version 1803 (Server Core installation)", "4338819"}:        "4345421",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for 32-bit Systems", "4338819"}:                    "4345421",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for x64-based Systems", "4338819"}:                 "4345421",
	{"Windows 10 Version 1803 for 32-bit Systems", "4338819"}:                                                       "4345421",
	{"Windows 10 Version 1803 for x64-based Systems", "4338819"}:                                                    "4345421",
	{"Windows Server, Version 1803 (Server Core installation)", "4338819"}:                                          "4345421",
	{"Internet Explorer 11 on Windows 10 Version 1607 for 32-bit Systems", "4338814"}:                               "4346877",
	{"Internet Explorer 11 on Windows 10 Version 1607 for x64-based Systems", "4338814"}:                            "4346877",
	{"Internet Explorer 11 on Windows Server 2016", "4338814"}:                                                      "4346877",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1607 for 32-bit Systems", "4338814"}:                       "4346877",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1607 for x64-based Systems", "4338814"}:                    "4346877",
	{"Microsoft .NET Framework 3.5 on Windows Server 2016", "4338814"}:                                              "4346877",
	{"Microsoft .NET Framework 3.5 on Windows Server 2016 (Server Core installation)", "4338814"}:                   "4346877",
	{"Microsoft .NET Framework 4.6.2/4.7/4.7.1/4.7.2 on Windows 10 Version 1607 for 32-bit Systems", "4338814"}:     "4346877",
	{"Microsoft .NET Framework 4.6.2/4.7/4.7.1/4.7.2 on Windows 10 Version 1607 for x64-based Systems", "4338814"}:  "4346877",
	{"Microsoft .NET Framework 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2016", "4338814"}:                            "4346877",
	{"Microsoft .NET Framework 4.6.2/4.7/4.7.1/4.7.2 on Windows Server 2016 (Server Core installation)", "4338814"}: "4346877",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1607 for 32-bit Systems", "4338814"}:                     "4346877",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1607 for x64-based Systems", "4338814"}:                  "4346877",
	{"Microsoft .NET Framework 4.7.2 on Windows Server 2016", "4338814"}:                                            "4346877",
	{"Microsoft .NET Framework 4.7.2 on Windows Server 2016 (Server Core installation)", "4338814"}:                 "4346877",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for 32-bit Systems", "4338814"}:                    "4346877",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for x64-based Systems", "4338814"}:                 "4346877",
	{"Microsoft Edge (EdgeHTML-based) on Windows Server 2016", "4338814"}:                                           "4346877",
	{"Windows 10 Version 1607 for 32-bit Systems", "4338814"}:                                                       "4346877",
	{"Windows 10 Version 1607 for x64-based Systems", "4338814"}:                                                    "4346877",
	{"Windows Server 2016", "4338814"}:                            "4346877",
	{"Windows Server 2016 (Server Core installation)", "4338814"}: "4346877",

	// 2018-Jul (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "4338824"}:                                                         "4338815",
	{"Windows 8.1 for x64-based Systems", "4338824"}:                                                      "4338815",
	{"Windows Server 2012 R2", "4338824"}:                                                                 "4338815",
	{"Windows Server 2012 R2 (Server Core installation)", "4338824"}:                                      "4338815",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4338823"}:                                            "4338818",
	{"Windows 7 for x64-based Systems Service Pack 1", "4338823"}:                                         "4338818",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4338823"}:                        "4338818",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4338823"}:                            "4338818",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4338823"}: "4338818",
	{"Windows Server 2012", "4338820"}:                                                                    "4338830",
	{"Windows Server 2012 (Server Core installation)", "4338820"}:                                         "4338830",

	// 2018-Aug (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4343897"}:                              "4343893",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4343897"}:                           "4343893",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for 32-bit Systems", "4343897"}:                      "4343893",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for x64-based Systems", "4343897"}:                   "4343893",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1709 (Server Core installation)", "4343897"}:         "4343893",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for 32-bit Systems", "4343897"}:              "4343893",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for x64-based Systems", "4343897"}:           "4343893",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows Server, Version 1709 (Server Core installation)", "4343897"}: "4343893",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4343897"}:                   "4343893",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4343897"}:                "4343893",
	{"Windows 10 Version 1709 for 32-bit Systems", "4343897"}:                                                      "4343893",
	{"Windows 10 Version 1709 for x64-based Systems", "4343897"}:                                                   "4343893",
	{"Windows Server, Version 1709 (Server Core installation)", "4343897"}:                                         "4343893",
	{"Internet Explorer 11 on Windows 10 Version 1803 for 32-bit Systems", "4343909"}:                              "4346783",
	{"Internet Explorer 11 on Windows 10 Version 1803 for x64-based Systems", "4343909"}:                           "4346783",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for 32-bit Systems", "4343909"}:                      "4346783",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for x64-based Systems", "4343909"}:                   "4346783",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1803 (Server Core installation)", "4343909"}:         "4346783",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for 32-bit Systems", "4343909"}:                    "4346783",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for x64-based Systems", "4343909"}:                 "4346783",
	{"Microsoft .NET Framework 4.7.2 on Windows Server, Version 1803 (Server Core installation)", "4343909"}:       "4346783",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for 32-bit Systems", "4343909"}:                   "4346783",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for x64-based Systems", "4343909"}:                "4346783",
	{"Windows 10 Version 1803 for 32-bit Systems", "4343909"}:                                                      "4346783",
	{"Windows 10 Version 1803 for x64-based Systems", "4343909"}:                                                   "4346783",
	{"Windows Server, Version 1803 (Server Core installation)", "4343909"}:                                         "4346783",

	// 2018-Aug (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "4343888"}:                                                         "4343898",
	{"Windows 8.1 for x64-based Systems", "4343888"}:                                                      "4343898",
	{"Windows Server 2012 R2", "4343888"}:                                                                 "4343898",
	{"Windows Server 2012 R2 (Server Core installation)", "4343888"}:                                      "4343898",
	{"Internet Explorer 11 on Windows 7 for 32-bit Systems Service Pack 1", "4343899"}:                    "4343900",
	{"Internet Explorer 11 on Windows 7 for x64-based Systems Service Pack 1", "4343899"}:                 "4343900",
	{"Internet Explorer 11 on Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4343899"}:    "4343900",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4343899"}:                                            "4343900",
	{"Windows 7 for x64-based Systems Service Pack 1", "4343899"}:                                         "4343900",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4343899"}:                        "4343900",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4343899"}:                            "4343900",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4343899"}: "4343900",
	{"Windows Server 2012", "4343896"}:                                                                    "4343901",
	{"Windows Server 2012 (Server Core installation)", "4343896"}:                                         "4343901",

	// 2018-Sep (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4457142"}:                              "4457136",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4457142"}:                           "4457136",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for 32-bit Systems", "4457142"}:                      "4457136",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for x64-based Systems", "4457142"}:                   "4457136",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1709 (Server Core installation)", "4457142"}:         "4457136",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for 32-bit Systems", "4457142"}:              "4457136",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for x64-based Systems", "4457142"}:           "4457136",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows Server, Version 1709 (Server Core installation)", "4457142"}: "4457136",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4457142"}:                   "4457136",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4457142"}:                "4457136",
	{"Windows 10 Version 1709 for 32-bit Systems", "4457142"}:                                                      "4457136",
	{"Windows 10 Version 1709 for x64-based Systems", "4457142"}:                                                   "4457136",
	{"Windows Server, Version 1709 (Server Core installation)", "4457142"}:                                         "4457136",
	{"Internet Explorer 11 on Windows 10 Version 1803 for 32-bit Systems", "4457128"}:                              "4464218",
	{"Internet Explorer 11 on Windows 10 Version 1803 for x64-based Systems", "4457128"}:                           "4464218",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for 32-bit Systems", "4457128"}:                      "4464218",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for x64-based Systems", "4457128"}:                   "4464218",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1803 (Server Core installation)", "4457128"}:         "4464218",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for 32-bit Systems", "4457128"}:                    "4464218",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for x64-based Systems", "4457128"}:                 "4464218",
	{"Microsoft .NET Framework 4.7.2 on Windows Server, Version 1803 (Server Core installation)", "4457128"}:       "4464218",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for 32-bit Systems", "4457128"}:                   "4464218",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for x64-based Systems", "4457128"}:                "4464218",
	{"Windows 10 Version 1803 for 32-bit Systems", "4457128"}:                                                      "4464218",
	{"Windows 10 Version 1803 for x64-based Systems", "4457128"}:                                                   "4464218",
	{"Windows Server, Version 1803 (Server Core installation)", "4457128"}:                                         "4464218",

	// 2018-Sep (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "4457143"}:                                                         "4457129",
	{"Windows 8.1 for x64-based Systems", "4457143"}:                                                      "4457129",
	{"Windows Server 2012 R2", "4457143"}:                                                                 "4457129",
	{"Windows Server 2012 R2 (Server Core installation)", "4457143"}:                                      "4457129",
	{"Windows Server 2012", "4457140"}:                                                                    "4457135",
	{"Windows Server 2012 (Server Core installation)", "4457140"}:                                         "4457135",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4457145"}:                                            "4457144",
	{"Windows 7 for x64-based Systems Service Pack 1", "4457145"}:                                         "4457144",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4457145"}:                        "4457144",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4457145"}:                            "4457144",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4457145"}: "4457144",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4457984"}:                                  "4458010",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4457984"}:       "4458010",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4457984"}:                           "4458010",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4457984"}:                               "4458010",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4457984"}:    "4458010",

	// 2018-Oct (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1607 for 32-bit Systems", "4462917"}:               "4462928",
	{"Internet Explorer 11 on Windows 10 Version 1607 for x64-based Systems", "4462917"}:            "4462928",
	{"Internet Explorer 11 on Windows Server 2016", "4462917"}:                                      "4462928",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for 32-bit Systems", "4462917"}:    "4462928",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for x64-based Systems", "4462917"}: "4462928",
	{"Microsoft Edge (EdgeHTML-based) on Windows Server 2016", "4462917"}:                           "4462928",
	{"Windows 10 Version 1607 for 32-bit Systems", "4462917"}:                                       "4462928",
	{"Windows 10 Version 1607 for x64-based Systems", "4462917"}:                                    "4462928",
	{"Windows Server 2016", "4462917"}:                                                              "4462928",
	{"Windows Server 2016 (Server Core installation)", "4462917"}:                                   "4462928",
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4462918"}:               "4462932",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4462918"}:            "4462932",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4462918"}:    "4462932",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4462918"}: "4462932",
	{"Windows 10 Version 1709 for 32-bit Systems", "4462918"}:                                       "4462932",
	{"Windows 10 Version 1709 for x64-based Systems", "4462918"}:                                    "4462932",
	{"Windows Server, Version 1709 (Server Core installation)", "4462918"}:                          "4462932",
	{"Internet Explorer 11 on Windows 10 Version 1803 for 32-bit Systems", "4462919"}:               "4462933",
	{"Internet Explorer 11 on Windows 10 Version 1803 for x64-based Systems", "4462919"}:            "4462933",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for 32-bit Systems", "4462919"}:    "4462933",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for x64-based Systems", "4462919"}: "4462933",
	{"Windows 10 Version 1803 for 32-bit Systems", "4462919"}:                                       "4462933",
	{"Windows 10 Version 1803 for x64-based Systems", "4462919"}:                                    "4462933",
	{"Windows Server, Version 1803 (Server Core installation)", "4462919"}:                          "4462933",
	{"Internet Explorer 11 on Windows 10 Version 1703 for 32-bit Systems", "4462937"}:               "4462939",
	{"Internet Explorer 11 on Windows 10 Version 1703 for x64-based Systems", "4462937"}:            "4462939",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for 32-bit Systems", "4462937"}:    "4462939",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for x64-based Systems", "4462937"}: "4462939",
	{"Windows 10 Version 1703 for 32-bit Systems", "4462937"}:                                       "4462939",
	{"Windows 10 Version 1703 for x64-based Systems", "4462937"}:                                    "4462939",

	// 2018-Oct (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4462915"}:                                            "4462923",
	{"Windows 7 for x64-based Systems Service Pack 1", "4462915"}:                                         "4462923",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4462915"}:                        "4462923",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4462915"}:                            "4462923",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4462915"}: "4462923",
	{"Windows 8.1 for 32-bit Systems", "4462941"}:                                                         "4462926",
	{"Windows 8.1 for x64-based Systems", "4462941"}:                                                      "4462926",
	{"Windows Server 2012 R2", "4462941"}:                                                                 "4462926",
	{"Windows Server 2012 R2 (Server Core installation)", "4462941"}:                                      "4462926",
	{"Windows Server 2012", "4462931"}:                                                                    "4462929",
	{"Windows Server 2012 (Server Core installation)", "4462931"}:                                         "4462929",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4463104"}:                                  "4463097",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4463104"}:       "4463097",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4463104"}:                           "4463097",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4463104"}:                               "4463097",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4463104"}:    "4463097",

	// 2018-Nov (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4467686"}:                 "4467681",
	{"Internet Explorer 11 on Windows 10 Version 1709 for ARM64-based Systems", "4467686"}:            "4467681",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4467686"}:              "4467681",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4467686"}:      "4467681",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for ARM64-based Systems", "4467686"}: "4467681",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4467686"}:   "4467681",
	{"Windows 10 Version 1709 for 32-bit Systems", "4467686"}:                                         "4467681",
	{"Windows 10 Version 1709 for ARM64-based Systems", "4467686"}:                                    "4467681",
	{"Windows 10 Version 1709 for x64-based Systems", "4467686"}:                                      "4467681",
	{"Windows Server, Version 1709 (Server Core installation)", "4467686"}:                            "4467681",
	{"Internet Explorer 11 on Windows 10 Version 1703 for 32-bit Systems", "4467696"}:                 "4467699",
	{"Internet Explorer 11 on Windows 10 Version 1703 for x64-based Systems", "4467696"}:              "4467699",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for 32-bit Systems", "4467696"}:      "4467699",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for x64-based Systems", "4467696"}:   "4467699",
	{"Windows 10 Version 1703 for 32-bit Systems", "4467696"}:                                         "4467699",
	{"Windows 10 Version 1703 for x64-based Systems", "4467696"}:                                      "4467699",
	{"Internet Explorer 11 on Windows 10 Version 1607 for 32-bit Systems", "4467691"}:                 "4478877",
	{"Internet Explorer 11 on Windows 10 Version 1607 for x64-based Systems", "4467691"}:              "4478877",
	{"Internet Explorer 11 on Windows Server 2016", "4467691"}:                                        "4478877",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for 32-bit Systems", "4467691"}:      "4478877",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for x64-based Systems", "4467691"}:   "4478877",
	{"Microsoft Edge (EdgeHTML-based) on Windows Server 2016", "4467691"}:                             "4478877",
	{"Windows 10 Version 1607 for 32-bit Systems", "4467691"}:                                         "4478877",
	{"Windows 10 Version 1607 for x64-based Systems", "4467691"}:                                      "4478877",
	{"Windows Server 2016", "4467691"}:                                                                "4478877",
	{"Windows Server 2016 (Server Core installation)", "4467691"}:                                     "4478877",

	// 2018-Nov (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4467106"}:                                            "4467107",
	{"Windows 7 for x64-based Systems Service Pack 1", "4467106"}:                                         "4467107",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4467106"}:                        "4467107",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4467106"}:                            "4467107",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4467106"}: "4467107",
	{"Windows 8.1 for 32-bit Systems", "4467703"}:                                                         "4467697",
	{"Windows 8.1 for x64-based Systems", "4467703"}:                                                      "4467697",
	{"Windows RT 8.1", "4467703"}:                                                                         "4467697",
	{"Windows Server 2012 R2", "4467703"}:                                                                 "4467697",
	{"Windows Server 2012 R2 (Server Core installation)", "4467703"}:                                      "4467697",
	{"Windows Server 2012", "4467678"}:                                                                    "4467701",
	{"Windows Server 2012 (Server Core installation)", "4467678"}:                                         "4467701",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4467700"}:                                  "4467706",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4467700"}:       "4467706",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4467700"}:                           "4467706",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4467700"}:                               "4467706",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4467700"}:    "4467706",

	// 2018-Dec (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4471328"}:                                            "4471318",
	{"Windows 7 for x64-based Systems Service Pack 1", "4471328"}:                                         "4471318",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4471328"}:                        "4471318",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4471328"}:                            "4471318",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4471328"}: "4471318",
	{"Windows 8.1 for 32-bit Systems", "4471322"}:                                                         "4471320",
	{"Windows 8.1 for x64-based Systems", "4471322"}:                                                      "4471320",
	{"Windows Server 2012 R2", "4471322"}:                                                                 "4471320",
	{"Windows Server 2012 R2 (Server Core installation)", "4471322"}:                                      "4471320",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4471319"}:                                  "4471325",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4471319"}:       "4471325",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4471319"}:                           "4471325",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4471319"}:                               "4471325",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4471319"}:    "4471325",
	{"Windows Server 2012", "4471326"}:                                                                    "4471330",
	{"Windows Server 2012 (Server Core installation)", "4471326"}:                                         "4471330",

	// 2019-Jan (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1703 for 32-bit Systems", "4480973"}:                              "4480959",
	{"Internet Explorer 11 on Windows 10 Version 1703 for x64-based Systems", "4480973"}:                           "4480959",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1703 for 32-bit Systems", "4480973"}:                      "4480959",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1703 for x64-based Systems", "4480973"}:                   "4480959",
	{"Microsoft .NET Framework 4.7/4.7.1/4.7.2 on Windows 10 Version 1703 for 32-bit Systems", "4480973"}:          "4480959",
	{"Microsoft .NET Framework 4.7/4.7.1/4.7.2 on Windows 10 Version 1703 for x64-based Systems", "4480973"}:       "4480959",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for 32-bit Systems", "4480973"}:                   "4480959",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for x64-based Systems", "4480973"}:                "4480959",
	{"Windows 10 Version 1703 for 32-bit Systems", "4480973"}:                                                      "4480959",
	{"Windows 10 Version 1703 for x64-based Systems", "4480973"}:                                                   "4480959",
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4480978"}:                              "4480967",
	{"Internet Explorer 11 on Windows 10 Version 1709 for ARM64-based Systems", "4480978"}:                         "4480967",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4480978"}:                           "4480967",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for 32-bit Systems", "4480978"}:                      "4480967",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for ARM64-based Systems", "4480978"}:                 "4480967",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for x64-based Systems", "4480978"}:                   "4480967",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for 32-bit Systems", "4480978"}:              "4480967",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for ARM64-based Systems", "4480978"}:         "4480967",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for x64-based Systems", "4480978"}:           "4480967",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4480978"}:                   "4480967",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for ARM64-based Systems", "4480978"}:              "4480967",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4480978"}:                "4480967",
	{"Windows 10 Version 1709 for 32-bit Systems", "4480978"}:                                                      "4480967",
	{"Windows 10 Version 1709 for ARM64-based Systems", "4480978"}:                                                 "4480967",
	{"Windows 10 Version 1709 for x64-based Systems", "4480978"}:                                                   "4480967",
	{"Windows Server, Version 1709 (Server Core installation)", "4480978"}:                                         "4480967",
	{"Internet Explorer 11 on Windows 10 Version 1803 for 32-bit Systems", "4480966"}:                              "4480976",
	{"Internet Explorer 11 on Windows 10 Version 1803 for ARM64-based Systems", "4480966"}:                         "4480976",
	{"Internet Explorer 11 on Windows 10 Version 1803 for x64-based Systems", "4480966"}:                           "4480976",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for 32-bit Systems", "4480966"}:                      "4480976",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for ARM64-based Systems", "4480966"}:                 "4480976",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for x64-based Systems", "4480966"}:                   "4480976",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1709 (Server Core installation)", "4480966"}:         "4480976",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1803 (Server Core installation)", "4480966"}:         "4480976",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows Server, Version 1709 (Server Core installation)", "4480966"}: "4480976",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for 32-bit Systems", "4480966"}:                    "4480976",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for ARM64-based Systems", "4480966"}:               "4480976",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for x64-based Systems", "4480966"}:                 "4480976",
	{"Microsoft .NET Framework 4.7.2 on Windows Server, Version 1803 (Server Core installation)", "4480966"}:       "4480976",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for 32-bit Systems", "4480966"}:                   "4480976",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for ARM64-based Systems", "4480966"}:              "4480976",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for x64-based Systems", "4480966"}:                "4480976",
	{"Windows 10 Version 1803 for 32-bit Systems", "4480966"}:                                                      "4480976",
	{"Windows 10 Version 1803 for ARM64-based Systems", "4480966"}:                                                 "4480976",
	{"Windows 10 Version 1803 for x64-based Systems", "4480966"}:                                                   "4480976",
	{"Windows Server, Version 1803 (Server Core installation)", "4480966"}:                                         "4480976",

	// 2019-Jan (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "4480964"}:                                                         "4480963",
	{"Windows 8.1 for x64-based Systems", "4480964"}:                                                      "4480963",
	{"Windows Server 2012 R2", "4480964"}:                                                                 "4480963",
	{"Windows Server 2012 R2 (Server Core installation)", "4480964"}:                                      "4480963",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4480957"}:                                  "4480968",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4480957"}:       "4480968",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4480957"}:                           "4480968",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4480957"}:                               "4480968",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4480957"}:    "4480968",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4480960"}:                                            "4480970",
	{"Windows 7 for x64-based Systems Service Pack 1", "4480960"}:                                         "4480970",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4480960"}:                        "4480970",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4480960"}:                            "4480970",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4480960"}: "4480970",
	{"Windows Server 2012", "4480972"}:                                                                    "4480975",
	{"Windows Server 2012 (Server Core installation)", "4480972"}:                                         "4480975",

	// 2019-Feb (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1703 for 32-bit Systems", "4487020"}:                              "4487011",
	{"Internet Explorer 11 on Windows 10 Version 1703 for x64-based Systems", "4487020"}:                           "4487011",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1703 for 32-bit Systems", "4487020"}:                      "4487011",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1703 for x64-based Systems", "4487020"}:                   "4487011",
	{"Microsoft .NET Framework 4.7/4.7.1/4.7.2 on Windows 10 Version 1703 for 32-bit Systems", "4487020"}:          "4487011",
	{"Microsoft .NET Framework 4.7/4.7.1/4.7.2 on Windows 10 Version 1703 for x64-based Systems", "4487020"}:       "4487011",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for 32-bit Systems", "4487020"}:                   "4487011",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for x64-based Systems", "4487020"}:                "4487011",
	{"Windows 10 Version 1703 for 32-bit Systems", "4487020"}:                                                      "4487011",
	{"Windows 10 Version 1703 for x64-based Systems", "4487020"}:                                                   "4487011",
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4486996"}:                              "4487021",
	{"Internet Explorer 11 on Windows 10 Version 1709 for ARM64-based Systems", "4486996"}:                         "4487021",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4486996"}:                           "4487021",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for 32-bit Systems", "4486996"}:                      "4487021",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for ARM64-based Systems", "4486996"}:                 "4487021",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1709 for x64-based Systems", "4486996"}:                   "4487021",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1709 (Server Core installation)", "4486996"}:         "4487021",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for 32-bit Systems", "4486996"}:              "4487021",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for ARM64-based Systems", "4486996"}:         "4487021",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows 10 Version 1709 for x64-based Systems", "4486996"}:           "4487021",
	{"Microsoft .NET Framework 4.7.1/4.7.2 on Windows Server, Version 1709 (Server Core installation)", "4486996"}: "4487021",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4486996"}:                   "4487021",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for ARM64-based Systems", "4486996"}:              "4487021",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4486996"}:                "4487021",
	{"Windows 10 Version 1709 for 32-bit Systems", "4486996"}:                                                      "4487021",
	{"Windows 10 Version 1709 for ARM64-based Systems", "4486996"}:                                                 "4487021",
	{"Windows 10 Version 1709 for x64-based Systems", "4486996"}:                                                   "4487021",
	{"Windows Server, Version 1709 (Server Core installation)", "4486996"}:                                         "4487021",
	{"Internet Explorer 11 on Windows 10 Version 1803 for 32-bit Systems", "4487017"}:                              "4487029",
	{"Internet Explorer 11 on Windows 10 Version 1803 for ARM64-based Systems", "4487017"}:                         "4487029",
	{"Internet Explorer 11 on Windows 10 Version 1803 for x64-based Systems", "4487017"}:                           "4487029",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for 32-bit Systems", "4487017"}:                      "4487029",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for ARM64-based Systems", "4487017"}:                 "4487029",
	{"Microsoft .NET Framework 3.5 on Windows 10 Version 1803 for x64-based Systems", "4487017"}:                   "4487029",
	{"Microsoft .NET Framework 3.5 on Windows Server, Version 1803 (Server Core installation)", "4487017"}:         "4487029",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for 32-bit Systems", "4487017"}:                    "4487029",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for ARM64-based Systems", "4487017"}:               "4487029",
	{"Microsoft .NET Framework 4.7.2 on Windows 10 Version 1803 for x64-based Systems", "4487017"}:                 "4487029",
	{"Microsoft .NET Framework 4.7.2 on Windows Server, Version 1803 (Server Core installation)", "4487017"}:       "4487029",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for 32-bit Systems", "4487017"}:                   "4487029",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for ARM64-based Systems", "4487017"}:              "4487029",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for x64-based Systems", "4487017"}:                "4487029",
	{"Windows 10 Version 1803 for 32-bit Systems", "4487017"}:                                                      "4487029",
	{"Windows 10 Version 1803 for ARM64-based Systems", "4487017"}:                                                 "4487029",
	{"Windows 10 Version 1803 for x64-based Systems", "4487017"}:                                                   "4487029",
	{"Windows Server, Version 1803 (Server Core installation)", "4487017"}:                                         "4487029",

	// 2019-Feb (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4486564"}:                                            "4486563",
	{"Windows 7 for x64-based Systems Service Pack 1", "4486564"}:                                         "4486563",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4486564"}:                        "4486563",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4486564"}:                            "4486563",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4486564"}: "4486563",
	{"Windows 8.1 for 32-bit Systems", "4487028"}:                                                         "4487000",
	{"Windows 8.1 for x64-based Systems", "4487028"}:                                                      "4487000",
	{"Windows Server 2012 R2", "4487028"}:                                                                 "4487000",
	{"Windows Server 2012 R2 (Server Core installation)", "4487028"}:                                      "4487000",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4487019"}:                                  "4487023",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4487019"}:       "4487023",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4487019"}:                           "4487023",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4487019"}:                               "4487023",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4487019"}:    "4487023",
	{"Windows Server 2012", "4486993"}:                                                                    "4487025",
	{"Windows Server 2012 (Server Core installation)", "4486993"}:                                         "4487025",

	// 2019-Mar (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1703 for 32-bit Systems", "4489871"}:                 "4489888",
	{"Internet Explorer 11 on Windows 10 Version 1703 for x64-based Systems", "4489871"}:              "4489888",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for 32-bit Systems", "4489871"}:      "4489888",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for x64-based Systems", "4489871"}:   "4489888",
	{"Windows 10 Version 1703 for 32-bit Systems", "4489871"}:                                         "4489888",
	{"Windows 10 Version 1703 for x64-based Systems", "4489871"}:                                      "4489888",
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4489886"}:                 "4489890",
	{"Internet Explorer 11 on Windows 10 Version 1709 for ARM64-based Systems", "4489886"}:            "4489890",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4489886"}:              "4489890",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4489886"}:      "4489890",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for ARM64-based Systems", "4489886"}: "4489890",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4489886"}:   "4489890",
	{"Windows 10 Version 1709 for 32-bit Systems", "4489886"}:                                         "4489890",
	{"Windows 10 Version 1709 for ARM64-based Systems", "4489886"}:                                    "4489890",
	{"Windows 10 Version 1709 for x64-based Systems", "4489886"}:                                      "4489890",
	{"Windows Server, Version 1709 (Server Core installation)", "4489886"}:                            "4489890",
	{"Internet Explorer 11 on Windows 10 Version 1803 for 32-bit Systems", "4489868"}:                 "4489894",
	{"Internet Explorer 11 on Windows 10 Version 1803 for ARM64-based Systems", "4489868"}:            "4489894",
	{"Internet Explorer 11 on Windows 10 Version 1803 for x64-based Systems", "4489868"}:              "4489894",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for 32-bit Systems", "4489868"}:      "4489894",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for ARM64-based Systems", "4489868"}: "4489894",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for x64-based Systems", "4489868"}:   "4489894",
	{"Windows 10 Version 1803 for 32-bit Systems", "4489868"}:                                         "4489894",
	{"Windows 10 Version 1803 for ARM64-based Systems", "4489868"}:                                    "4489894",
	{"Windows 10 Version 1803 for x64-based Systems", "4489868"}:                                      "4489894",
	{"Windows Server, Version 1803 (Server Core installation)", "4489868"}:                            "4489894",

	// 2019-Mar (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4489885"}:                                            "4489878",
	{"Windows 7 for x64-based Systems Service Pack 1", "4489885"}:                                         "4489878",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4489885"}:                        "4489878",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4489885"}:                            "4489878",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4489885"}: "4489878",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4489876"}:                                  "4489880",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4489876"}:       "4489880",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4489876"}:                           "4489880",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4489876"}:                               "4489880",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4489876"}:    "4489880",
	{"Windows 8.1 for 32-bit Systems", "4489883"}:                                                         "4489881",
	{"Windows 8.1 for x64-based Systems", "4489883"}:                                                      "4489881",
	{"Windows Server 2012 R2", "4489883"}:                                                                 "4489881",
	{"Windows Server 2012 R2 (Server Core installation)", "4489883"}:                                      "4489881",
	{"Windows Server 2012", "4489884"}:                                                                    "4489891",
	{"Windows Server 2012 (Server Core installation)", "4489884"}:                                         "4489891",

	// 2019-Apr (Delta→Cumulative)
	{"Internet Explorer 11 on Windows 10 Version 1703 for 32-bit Systems", "4493474"}:                 "4493436",
	{"Internet Explorer 11 on Windows 10 Version 1703 for x64-based Systems", "4493474"}:              "4493436",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for 32-bit Systems", "4493474"}:      "4493436",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1703 for x64-based Systems", "4493474"}:   "4493436",
	{"Windows 10 Version 1703 for 32-bit Systems", "4493474"}:                                         "4493436",
	{"Windows 10 Version 1703 for x64-based Systems", "4493474"}:                                      "4493436",
	{"Internet Explorer 11 on Windows 10 Version 1803 for 32-bit Systems", "4493464"}:                 "4493437",
	{"Internet Explorer 11 on Windows 10 Version 1803 for ARM64-based Systems", "4493464"}:            "4493437",
	{"Internet Explorer 11 on Windows 10 Version 1803 for x64-based Systems", "4493464"}:              "4493437",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for 32-bit Systems", "4493464"}:      "4493437",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for ARM64-based Systems", "4493464"}: "4493437",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1803 for x64-based Systems", "4493464"}:   "4493437",
	{"Windows 10 Version 1803 for 32-bit Systems", "4493464"}:                                         "4493437",
	{"Windows 10 Version 1803 for ARM64-based Systems", "4493464"}:                                    "4493437",
	{"Windows 10 Version 1803 for x64-based Systems", "4493464"}:                                      "4493437",
	{"Windows Server, Version 1803 (Server Core installation)", "4493464"}:                            "4493437",
	{"Internet Explorer 11 on Windows 10 Version 1709 for 32-bit Systems", "4493441"}:                 "4493440",
	{"Internet Explorer 11 on Windows 10 Version 1709 for ARM64-based Systems", "4493441"}:            "4493440",
	{"Internet Explorer 11 on Windows 10 Version 1709 for x64-based Systems", "4493441"}:              "4493440",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for 32-bit Systems", "4493441"}:      "4493440",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for ARM64-based Systems", "4493441"}: "4493440",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1709 for x64-based Systems", "4493441"}:   "4493440",
	{"Windows 10 Version 1709 for 32-bit Systems", "4493441"}:                                         "4493440",
	{"Windows 10 Version 1709 for ARM64-based Systems", "4493441"}:                                    "4493440",
	{"Windows 10 Version 1709 for x64-based Systems", "4493441"}:                                      "4493440",
	{"Windows Server, Version 1709 (Server Core installation)", "4493441"}:                            "4493440",
	{"Internet Explorer 11 on Windows 10 Version 1607 for 32-bit Systems", "4493470"}:                 "4499418",
	{"Internet Explorer 11 on Windows 10 Version 1607 for x64-based Systems", "4493470"}:              "4499418",
	{"Internet Explorer 11 on Windows Server 2016", "4493470"}:                                        "4499418",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for 32-bit Systems", "4493470"}:      "4499418",
	{"Microsoft Edge (EdgeHTML-based) on Windows 10 Version 1607 for x64-based Systems", "4493470"}:   "4499418",
	{"Microsoft Edge (EdgeHTML-based) on Windows Server 2016", "4493470"}:                             "4499418",
	{"Windows 10 Version 1607 for 32-bit Systems", "4493470"}:                                         "4499418",
	{"Windows 10 Version 1607 for x64-based Systems", "4493470"}:                                      "4499418",
	{"Windows Server 2016", "4493470"}:                                                                "4499418",
	{"Windows Server 2016 (Server Core installation)", "4493470"}:                                     "4499418",

	// 2019-Apr (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "4493467"}:                                                         "4493446",
	{"Windows 8.1 for x64-based Systems", "4493467"}:                                                      "4493446",
	{"Windows Server 2012 R2", "4493467"}:                                                                 "4493446",
	{"Windows Server 2012 R2 (Server Core installation)", "4493467"}:                                      "4493446",
	{"Windows Server 2012", "4493450"}:                                                                    "4493451",
	{"Windows Server 2012 (Server Core installation)", "4493450"}:                                         "4493451",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4493458"}:                                  "4493471",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4493458"}:       "4493471",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4493458"}:                           "4493471",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4493458"}:                               "4493471",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4493458"}:    "4493471",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4493448"}:                                            "4493472",
	{"Windows 7 for x64-based Systems Service Pack 1", "4493448"}:                                         "4493472",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4493448"}:                        "4493472",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4493448"}:                            "4493472",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4493448"}: "4493472",

	// 2019-May (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4499180"}:                                  "4499149",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4499180"}:       "4499149",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4499180"}:                           "4499149",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4499180"}:                               "4499149",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4499180"}:    "4499149",
	{"Windows 8.1 for 32-bit Systems", "4499165"}:                                                         "4499151",
	{"Windows 8.1 for x64-based Systems", "4499165"}:                                                      "4499151",
	{"Windows Server 2012 R2", "4499165"}:                                                                 "4499151",
	{"Windows Server 2012 R2 (Server Core installation)", "4499165"}:                                      "4499151",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4499175"}:                                            "4499164",
	{"Windows 7 for x64-based Systems Service Pack 1", "4499175"}:                                         "4499164",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4499175"}:                        "4499164",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4499175"}:                            "4499164",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4499175"}: "4499164",
	{"Windows Server 2012", "4499158"}:                                                                    "4499171",
	{"Windows Server 2012 (Server Core installation)", "4499158"}:                                         "4499171",

	// 2019-Jun (SecurityOnly→MonthlyRollup)
	{"Internet Explorer 9 on Windows Server 2008 for x64-based Systems Service Pack 2", "4503287"}:        "4503273",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4503287"}:                                  "4503273",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4503287"}:       "4503273",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4503287"}:                           "4503273",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4503287"}:                               "4503273",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4503287"}:    "4503273",
	{"Windows 8.1 for 32-bit Systems", "4503290"}:                                                         "4503276",
	{"Windows 8.1 for x64-based Systems", "4503290"}:                                                      "4503276",
	{"Windows Server 2012 R2", "4503290"}:                                                                 "4503276",
	{"Windows Server 2012 R2 (Server Core installation)", "4503290"}:                                      "4503276",
	{"Windows Server 2012", "4503263"}:                                                                    "4503285",
	{"Windows Server 2012 (Server Core installation)", "4503263"}:                                         "4503285",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4503269"}:                                            "4503292",
	{"Windows 7 for x64-based Systems Service Pack 1", "4503269"}:                                         "4503292",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4503269"}:                        "4503292",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4503269"}:                            "4503292",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4503269"}: "4503292",

	// 2019-Jul (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "4507457"}:                                                         "4507448",
	{"Windows 8.1 for x64-based Systems", "4507457"}:                                                      "4507448",
	{"Windows Server 2012 R2", "4507457"}:                                                                 "4507448",
	{"Windows Server 2012 R2 (Server Core installation)", "4507457"}:                                      "4507448",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4507456"}:                                            "4507449",
	{"Windows 7 for x64-based Systems Service Pack 1", "4507456"}:                                         "4507449",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4507456"}:                        "4507449",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4507456"}:                            "4507449",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4507456"}: "4507449",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4507461"}:                                  "4507452",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4507461"}:       "4507452",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4507461"}:                           "4507452",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4507461"}:                               "4507452",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4507461"}:    "4507452",
	{"Windows Server 2012", "4507464"}:                                                                    "4507462",
	{"Windows Server 2012 (Server Core installation)", "4507464"}:                                         "4507462",

	// 2019-Aug (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4512491"}:                                  "4512476",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4512491"}:       "4512476",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4512491"}:                           "4512476",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4512491"}:                               "4512476",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4512491"}:    "4512476",
	{"Windows 8.1 for 32-bit Systems", "4512489"}:                                                         "4512488",
	{"Windows 8.1 for x64-based Systems", "4512489"}:                                                      "4512488",
	{"Windows Server 2012 R2", "4512489"}:                                                                 "4512488",
	{"Windows Server 2012 R2 (Server Core installation)", "4512489"}:                                      "4512488",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4512486"}:                                            "4512506",
	{"Windows 7 for x64-based Systems Service Pack 1", "4512486"}:                                         "4512506",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4512486"}:                        "4512506",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4512486"}:                            "4512506",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4512486"}: "4512506",
	{"Windows Server 2012", "4512482"}:                                                                    "4512518",
	{"Windows Server 2012 (Server Core installation)", "4512482"}:                                         "4512518",

	// 2019-Sep (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4516051"}:                                  "4516026",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4516051"}:       "4516026",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4516051"}:                           "4516026",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4516051"}:                               "4516026",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4516051"}:    "4516026",
	{"Windows Server 2012", "4516062"}:                                                                    "4516055",
	{"Windows Server 2012 (Server Core installation)", "4516062"}:                                         "4516055",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4516033"}:                                            "4516065",
	{"Windows 7 for x64-based Systems Service Pack 1", "4516033"}:                                         "4516065",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4516033"}:                        "4516065",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4516033"}:                            "4516065",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4516033"}: "4516065",
	{"Windows 8.1 for 32-bit Systems", "4516064"}:                                                         "4516067",
	{"Windows 8.1 for x64-based Systems", "4516064"}:                                                      "4516067",
	{"Windows Server 2012 R2", "4516064"}:                                                                 "4516067",
	{"Windows Server 2012 R2 (Server Core installation)", "4516064"}:                                      "4516067",

	// 2019-Oct (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4520009"}:                                  "4520002",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4520009"}:       "4520002",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4520009"}:                           "4520002",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4520009"}:                               "4520002",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4520009"}:    "4520002",
	{"Windows 8.1 for 32-bit Systems", "4519990"}:                                                         "4520005",
	{"Windows 8.1 for x64-based Systems", "4519990"}:                                                      "4520005",
	{"Windows Server 2012 R2", "4519990"}:                                                                 "4520005",
	{"Windows Server 2012 R2 (Server Core installation)", "4519990"}:                                      "4520005",
	{"Windows Server 2012", "4519985"}:                                                                    "4524154",
	{"Windows Server 2012 (Server Core installation)", "4519985"}:                                         "4524154",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4520003"}:                                            "4524157",
	{"Windows 7 for x64-based Systems Service Pack 1", "4520003"}:                                         "4524157",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4520003"}:                        "4524157",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4520003"}:                            "4524157",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4520003"}: "4524157",

	// 2019-Nov (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4525239"}:                                  "4525234",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4525239"}:       "4525234",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4525239"}:                           "4525234",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4525239"}:                               "4525234",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4525239"}:    "4525234",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4525233"}:                                            "4525235",
	{"Windows 7 for x64-based Systems Service Pack 1", "4525233"}:                                         "4525235",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4525233"}:                        "4525235",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4525233"}:                            "4525235",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4525233"}: "4525235",
	{"Windows 8.1 for 32-bit Systems", "4525250"}:                                                         "4525243",
	{"Windows 8.1 for x64-based Systems", "4525250"}:                                                      "4525243",
	{"Windows Server 2012 R2", "4525250"}:                                                                 "4525243",
	{"Windows Server 2012 R2 (Server Core installation)", "4525250"}:                                      "4525243",
	{"Windows Server 2012", "4525253"}:                                                                    "4525246",
	{"Windows Server 2012 (Server Core installation)", "4525253"}:                                         "4525246",

	// 2019-Dec (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "4530698"}:                                                                    "4530691",
	{"Windows Server 2012 (Server Core installation)", "4530698"}:                                         "4530691",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4530719"}:                                  "4530695",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4530719"}:       "4530695",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4530719"}:                           "4530695",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4530719"}:                               "4530695",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4530719"}:    "4530695",
	{"Windows 8.1 for 32-bit Systems", "4530730"}:                                                         "4530702",
	{"Windows 8.1 for x64-based Systems", "4530730"}:                                                      "4530702",
	{"Windows Server 2012 R2", "4530730"}:                                                                 "4530702",
	{"Windows Server 2012 R2 (Server Core installation)", "4530730"}:                                      "4530702",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4530692"}:                                            "4530734",
	{"Windows 7 for x64-based Systems Service Pack 1", "4530692"}:                                         "4530734",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4530692"}:                        "4530734",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4530692"}:                            "4530734",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4530692"}: "4530734",

	// 2020-Jan (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "4534288"}:                                                                    "4534283",
	{"Windows Server 2012 (Server Core installation)", "4534288"}:                                         "4534283",
	{"Windows 8.1 for 32-bit Systems", "4534309"}:                                                         "4534297",
	{"Windows 8.1 for x64-based Systems", "4534309"}:                                                      "4534297",
	{"Windows Server 2012 R2", "4534309"}:                                                                 "4534297",
	{"Windows Server 2012 R2 (Server Core installation)", "4534309"}:                                      "4534297",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4534312"}:                                  "4534303",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4534312"}:       "4534303",
	{"Windows Server 2008 for Itanium-based Systems Service Pack 2", "4534312"}:                           "4534303",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4534312"}:                               "4534303",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4534312"}:    "4534303",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4534314"}:                                            "4534310",
	{"Windows 7 for x64-based Systems Service Pack 1", "4534314"}:                                         "4534310",
	{"Windows Server 2008 R2 for Itanium-based Systems Service Pack 1", "4534314"}:                        "4534310",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4534314"}:                            "4534310",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4534314"}: "4534310",

	// 2020-Feb (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4537822"}:                                  "4537810",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4537822"}:       "4537810",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4537822"}:                               "4537810",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4537822"}:    "4537810",
	{"Windows Server 2012", "4537794"}:                                                                    "4537814",
	{"Windows Server 2012 (Server Core installation)", "4537794"}:                                         "4537814",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4537813"}:                                            "4537820",
	{"Windows 7 for x64-based Systems Service Pack 1", "4537813"}:                                         "4537820",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4537813"}:                            "4537820",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4537813"}: "4537820",
	{"Windows 8.1 for 32-bit Systems", "4537803"}:                                                         "4537821",
	{"Windows 8.1 for x64-based Systems", "4537803"}:                                                      "4537821",
	{"Windows Server 2012 R2", "4537803"}:                                                                 "4537821",
	{"Windows Server 2012 R2 (Server Core installation)", "4537803"}:                                      "4537821",

	// 2020-Mar (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4541500"}:                                            "4540688",
	{"Windows 7 for x64-based Systems Service Pack 1", "4541500"}:                                         "4540688",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4541500"}:                            "4540688",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4541500"}: "4540688",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4541504"}:                                  "4541506",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4541504"}:       "4541506",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4541504"}:                               "4541506",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4541504"}:    "4541506",
	{"Windows 8.1 for 32-bit Systems", "4541505"}:                                                         "4541509",
	{"Windows 8.1 for x64-based Systems", "4541505"}:                                                      "4541509",
	{"Windows Server 2012 R2", "4541505"}:                                                                 "4541509",
	{"Windows Server 2012 R2 (Server Core installation)", "4541505"}:                                      "4541509",
	{"Windows Server 2012", "4540694"}:                                                                    "4541510",
	{"Windows Server 2012 (Server Core installation)", "4540694"}:                                         "4541510",

	// 2020-Apr (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "4550971"}:                                                                    "4550917",
	{"Windows Server 2012 (Server Core installation)", "4550971"}:                                         "4550917",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4550957"}:                                  "4550951",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4550957"}:       "4550951",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4550957"}:                               "4550951",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4550957"}:    "4550951",
	{"Windows 8.1 for 32-bit Systems", "4550970"}:                                                         "4550961",
	{"Windows 8.1 for x64-based Systems", "4550970"}:                                                      "4550961",
	{"Windows Server 2012 R2", "4550970"}:                                                                 "4550961",
	{"Windows Server 2012 R2 (Server Core installation)", "4550970"}:                                      "4550961",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4550965"}:                                            "4550964",
	{"Windows 7 for x64-based Systems Service Pack 1", "4550965"}:                                         "4550964",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4550965"}:                            "4550964",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4550965"}: "4550964",

	// 2020-May (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4556843"}:                                            "4556836",
	{"Windows 7 for x64-based Systems Service Pack 1", "4556843"}:                                         "4556836",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4556843"}:                            "4556836",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4556843"}: "4556836",
	{"Windows Server 2012", "4556852"}:                                                                    "4556840",
	{"Windows Server 2012 (Server Core installation)", "4556852"}:                                         "4556840",
	{"Windows 8.1 for 32-bit Systems", "4556853"}:                                                         "4556846",
	{"Windows 8.1 for x64-based Systems", "4556853"}:                                                      "4556846",
	{"Windows Server 2012 R2", "4556853"}:                                                                 "4556846",
	{"Windows Server 2012 R2 (Server Core installation)", "4556853"}:                                      "4556846",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4556854"}:                                  "4556860",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4556854"}:       "4556860",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4556854"}:                               "4556860",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4556854"}:    "4556860",

	// 2020-Jun (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "4561674"}:                                                                    "4561612",
	{"Windows Server 2012 (Server Core installation)", "4561674"}:                                         "4561612",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4561669"}:                                            "4561643",
	{"Windows 7 for x64-based Systems Service Pack 1", "4561669"}:                                         "4561643",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4561669"}:                            "4561643",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4561669"}: "4561643",
	{"Windows 8.1 for 32-bit Systems", "4561673"}:                                                         "4561666",
	{"Windows 8.1 for x64-based Systems", "4561673"}:                                                      "4561666",
	{"Windows Server 2012 R2", "4561673"}:                                                                 "4561666",
	{"Windows Server 2012 R2 (Server Core installation)", "4561673"}:                                      "4561666",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4561645"}:                                  "4561670",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4561645"}:       "4561670",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4561645"}:                               "4561670",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4561645"}:    "4561670",

	// 2020-Jul (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4565539"}:                                            "4565524",
	{"Windows 7 for x64-based Systems Service Pack 1", "4565539"}:                                         "4565524",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4565539"}:                            "4565524",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4565539"}: "4565524",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4565529"}:                                  "4565536",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4565529"}:       "4565536",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4565529"}:                               "4565536",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4565529"}:    "4565536",
	{"Windows Server 2012", "4565535"}:                                                                    "4565537",
	{"Windows Server 2012 (Server Core installation)", "4565535"}:                                         "4565537",
	{"Windows 8.1 for 32-bit Systems", "4565540"}:                                                         "4565541",
	{"Windows 8.1 for x64-based Systems", "4565540"}:                                                      "4565541",
	{"Windows Server 2012 R2", "4565540"}:                                                                 "4565541",
	{"Windows Server 2012 R2 (Server Core installation)", "4565540"}:                                      "4565541",

	// 2020-Aug (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "4571723"}:                                                         "4571703",
	{"Windows 8.1 for x64-based Systems", "4571723"}:                                                      "4571703",
	{"Windows Server 2012 R2", "4571723"}:                                                                 "4571703",
	{"Windows Server 2012 R2 (Server Core installation)", "4571723"}:                                      "4571703",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4571719"}:                                            "4571729",
	{"Windows 7 for x64-based Systems Service Pack 1", "4571719"}:                                         "4571729",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4571719"}:                            "4571729",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4571719"}: "4571729",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4571746"}:                                  "4571730",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4571746"}:       "4571730",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4571746"}:                               "4571730",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4571746"}:    "4571730",
	{"Windows Server 2012", "4571702"}:                                                                    "4571736",
	{"Windows Server 2012 (Server Core installation)", "4571702"}:                                         "4571736",

	// 2020-Sep (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "4577048"}:                                                                    "4577038",
	{"Windows Server 2012 (Server Core installation)", "4577048"}:                                         "4577038",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4577053"}:                                            "4577051",
	{"Windows 7 for x64-based Systems Service Pack 1", "4577053"}:                                         "4577051",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4577053"}:                            "4577051",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4577053"}: "4577051",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4577070"}:                                  "4577064",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4577070"}:       "4577064",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4577070"}:                               "4577064",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4577070"}:    "4577064",
	{"Windows 8.1 for 32-bit Systems", "4577071"}:                                                         "4577066",
	{"Windows 8.1 for x64-based Systems", "4577071"}:                                                      "4577066",
	{"Windows Server 2012 R2", "4577071"}:                                                                 "4577066",
	{"Windows Server 2012 R2 (Server Core installation)", "4577071"}:                                      "4577066",

	// 2020-Oct (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4580387"}:                                            "4580345",
	{"Windows 7 for x64-based Systems Service Pack 1", "4580387"}:                                         "4580345",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4580387"}:                            "4580345",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4580387"}: "4580345",
	{"Windows 8.1 for 32-bit Systems", "4580358"}:                                                         "4580347",
	{"Windows 8.1 for x64-based Systems", "4580358"}:                                                      "4580347",
	{"Windows Server 2012 R2", "4580358"}:                                                                 "4580347",
	{"Windows Server 2012 R2 (Server Core installation)", "4580358"}:                                      "4580347",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4580385"}:                                  "4580378",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4580385"}:       "4580378",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4580385"}:                               "4580378",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4580385"}:    "4580378",
	{"Windows Server 2012", "4580353"}:                                                                    "4580382",
	{"Windows Server 2012 (Server Core installation)", "4580353"}:                                         "4580382",

	// 2020-Nov (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4586817"}:                                  "4586807",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4586817"}:       "4586807",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4586817"}:                               "4586807",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4586817"}:    "4586807",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4586805"}:                                            "4586827",
	{"Windows 7 for x64-based Systems Service Pack 1", "4586805"}:                                         "4586827",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4586805"}:                            "4586827",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4586805"}: "4586827",
	{"Windows Server 2012", "4586808"}:                                                                    "4586834",
	{"Windows Server 2012 (Server Core installation)", "4586808"}:                                         "4586834",
	{"Windows 8.1 for 32-bit Systems", "4586823"}:                                                         "4586845",
	{"Windows 8.1 for x64-based Systems", "4586823"}:                                                      "4586845",
	{"Windows Server 2012 R2", "4586823"}:                                                                 "4586845",
	{"Windows Server 2012 R2 (Server Core installation)", "4586823"}:                                      "4586845",

	// 2020-Dec (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "4592497"}:                                                                    "4592468",
	{"Windows Server 2012 (Server Core installation)", "4592497"}:                                         "4592468",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4592503"}:                                            "4592471",
	{"Windows 7 for x64-based Systems Service Pack 1", "4592503"}:                                         "4592471",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4592503"}:                            "4592471",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4592503"}: "4592471",
	{"Windows 8.1 for 32-bit Systems", "4592495"}:                                                         "4592484",
	{"Windows 8.1 for x64-based Systems", "4592495"}:                                                      "4592484",
	{"Windows Server 2012 R2", "4592495"}:                                                                 "4592484",
	{"Windows Server 2012 R2 (Server Core installation)", "4592495"}:                                      "4592484",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4592504"}:                                  "4592498",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4592504"}:       "4592498",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4592504"}:                               "4592498",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4592504"}:    "4592498",

	// 2021-Jan (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "4598297"}:                                                                    "4598278",
	{"Windows Server 2012 (Server Core installation)", "4598297"}:                                         "4598278",
	{"Windows 7 for 32-bit Systems Service Pack 1", "4598289"}:                                            "4598279",
	{"Windows 7 for x64-based Systems Service Pack 1", "4598289"}:                                         "4598279",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4598289"}:                            "4598279",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4598289"}: "4598279",
	{"Windows 8.1 for 32-bit Systems", "4598275"}:                                                         "4598285",
	{"Windows 8.1 for x64-based Systems", "4598275"}:                                                      "4598285",
	{"Windows Server 2012 R2", "4598275"}:                                                                 "4598285",
	{"Windows Server 2012 R2 (Server Core installation)", "4598275"}:                                      "4598285",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4598287"}:                                  "4598288",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4598287"}:       "4598288",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4598287"}:                               "4598288",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4598287"}:    "4598288",

	// 2021-Feb (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "4601363"}:                                            "4601347",
	{"Windows 7 for x64-based Systems Service Pack 1", "4601363"}:                                         "4601347",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "4601363"}:                            "4601347",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "4601363"}: "4601347",
	{"Windows Server 2012", "4601357"}:                                                                    "4601348",
	{"Windows Server 2012 (Server Core installation)", "4601357"}:                                         "4601348",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "4601366"}:                                  "4601360",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "4601366"}:       "4601360",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "4601366"}:                               "4601360",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "4601366"}:    "4601360",
	{"Windows 8.1 for 32-bit Systems", "4601349"}:                                                         "4601384",
	{"Windows 8.1 for x64-based Systems", "4601349"}:                                                      "4601384",
	{"Windows Server 2012 R2", "4601349"}:                                                                 "4601384",
	{"Windows Server 2012 R2 (Server Core installation)", "4601349"}:                                      "4601384",

	// 2021-Mar (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "5000851"}:                                            "5000841",
	{"Windows 7 for x64-based Systems Service Pack 1", "5000851"}:                                         "5000841",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5000851"}:                            "5000841",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5000851"}: "5000841",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5000856"}:                                  "5000844",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5000856"}:       "5000844",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5000856"}:                               "5000844",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5000856"}:    "5000844",
	{"Windows Server 2012", "5000840"}:                                                                    "5000847",
	{"Windows Server 2012 (Server Core installation)", "5000840"}:                                         "5000847",
	{"Windows 8.1 for 32-bit Systems", "5000853"}:                                                         "5000848",
	{"Windows 8.1 for x64-based Systems", "5000853"}:                                                      "5000848",
	{"Windows Server 2012 R2", "5000853"}:                                                                 "5000848",
	{"Windows Server 2012 R2 (Server Core installation)", "5000853"}:                                      "5000848",

	// 2021-Apr (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "5001392"}:                                            "5001335",
	{"Windows 7 for x64-based Systems Service Pack 1", "5001392"}:                                         "5001335",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5001392"}:                            "5001335",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5001392"}: "5001335",
	{"Windows 8.1 for 32-bit Systems", "5001393"}:                                                         "5001382",
	{"Windows 8.1 for x64-based Systems", "5001393"}:                                                      "5001382",
	{"Windows Server 2012 R2", "5001393"}:                                                                 "5001382",
	{"Windows Server 2012 R2 (Server Core installation)", "5001393"}:                                      "5001382",
	{"Windows Server 2012", "5001383"}:                                                                    "5001387",
	{"Windows Server 2012 (Server Core installation)", "5001383"}:                                         "5001387",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5001332"}:                                  "5001389",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5001332"}:       "5001389",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5001332"}:                               "5001389",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5001332"}:    "5001389",

	// 2021-May (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "5003203"}:                                                                    "5003208",
	{"Windows Server 2012 (Server Core installation)", "5003203"}:                                         "5003208",
	{"Windows 8.1 for 32-bit Systems", "5003220"}:                                                         "5003209",
	{"Windows 8.1 for x64-based Systems", "5003220"}:                                                      "5003209",
	{"Windows Server 2012 R2", "5003220"}:                                                                 "5003209",
	{"Windows Server 2012 R2 (Server Core installation)", "5003220"}:                                      "5003209",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5003225"}:                                  "5003210",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5003225"}:       "5003210",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5003225"}:                               "5003210",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5003225"}:    "5003210",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5003228"}:                                            "5003233",
	{"Windows 7 for x64-based Systems Service Pack 1", "5003228"}:                                         "5003233",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5003228"}:                            "5003233",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5003228"}: "5003233",

	// 2021-Jun (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5003695"}:                                  "5003661",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5003695"}:       "5003661",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5003695"}:                               "5003661",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5003695"}:    "5003661",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5003694"}:                                            "5003667",
	{"Windows 7 for x64-based Systems Service Pack 1", "5003694"}:                                         "5003667",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5003694"}:                            "5003667",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5003694"}: "5003667",
	{"Windows 8.1 for 32-bit Systems", "5003681"}:                                                         "5003671",
	{"Windows 8.1 for x64-based Systems", "5003681"}:                                                      "5003671",
	{"Windows Server 2012 R2", "5003681"}:                                                                 "5003671",
	{"Windows Server 2012 R2 (Server Core installation)", "5003681"}:                                      "5003671",
	{"Windows Server 2012", "5003696"}:                                                                    "5003697",
	{"Windows Server 2012 (Server Core installation)", "5003696"}:                                         "5003697",

	// 2021-Jul (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "5004307"}:                                            "5004289",
	{"Windows 7 for x64-based Systems Service Pack 1", "5004307"}:                                         "5004289",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5004307"}:                            "5004289",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5004307"}: "5004289",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5004951"}:                            "5004289",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5004951"}: "5004289",
	{"Windows 8.1 for 32-bit Systems", "5004285"}:                                                         "5004954",
	{"Windows 8.1 for x64-based Systems", "5004285"}:                                                      "5004954",
	{"Windows Server 2012 R2", "5004285"}:                                                                 "5004954",
	{"Windows Server 2012 R2 (Server Core installation)", "5004285"}:                                      "5004954",
	{"Windows Server 2012 R2", "5004958"}:                                                                 "5004954",
	{"Windows Server 2012 R2 (Server Core installation)", "5004958"}:                                      "5004954",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5004299"}:                                  "5004955",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5004299"}:       "5004955",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5004299"}:                               "5004955",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5004299"}:    "5004955",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5004959"}:                                  "5004955",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5004959"}:       "5004955",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5004959"}:                               "5004955",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5004959"}:    "5004955",
	{"Windows Server 2012", "5004302"}:                                                                    "5004956",
	{"Windows Server 2012 (Server Core installation)", "5004302"}:                                         "5004956",
	{"Windows Server 2012", "5004960"}:                                                                    "5004956",
	{"Windows Server 2012 (Server Core installation)", "5004960"}:                                         "5004956",

	// 2021-Aug (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "5005106"}:                                                         "5005076",
	{"Windows 8.1 for x64-based Systems", "5005106"}:                                                      "5005076",
	{"Windows Server 2012 R2", "5005106"}:                                                                 "5005076",
	{"Windows Server 2012 R2 (Server Core installation)", "5005106"}:                                      "5005076",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5005089"}:                                            "5005088",
	{"Windows 7 for x64-based Systems Service Pack 1", "5005089"}:                                         "5005088",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5005089"}:                            "5005088",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5005089"}: "5005088",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5005095"}:                                  "5005090",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5005095"}:       "5005090",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5005095"}:                               "5005090",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5005095"}:    "5005090",
	{"Windows Server 2012", "5005094"}:                                                                    "5005099",
	{"Windows Server 2012 (Server Core installation)", "5005094"}:                                         "5005099",

	// 2021-Sep (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5005618"}:                                  "5005606",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5005618"}:       "5005606",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5005618"}:                               "5005606",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5005618"}:    "5005606",
	{"Windows 8.1 for 32-bit Systems", "5005627"}:                                                         "5005613",
	{"Windows 8.1 for x64-based Systems", "5005627"}:                                                      "5005613",
	{"Windows Server 2012 R2", "5005627"}:                                                                 "5005613",
	{"Windows Server 2012 R2 (Server Core installation)", "5005627"}:                                      "5005613",
	{"Windows Server 2012", "5005607"}:                                                                    "5005623",
	{"Windows Server 2012 (Server Core installation)", "5005607"}:                                         "5005623",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5005615"}:                                            "5005633",
	{"Windows 7 for x64-based Systems Service Pack 1", "5005615"}:                                         "5005633",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5005615"}:                            "5005633",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5005615"}: "5005633",

	// 2021-Oct (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "5006729"}:                                                         "5006714",
	{"Windows 8.1 for x64-based Systems", "5006729"}:                                                      "5006714",
	{"Windows Server 2012 R2", "5006729"}:                                                                 "5006714",
	{"Windows Server 2012 R2 (Server Core installation)", "5006729"}:                                      "5006714",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5006715"}:                                  "5006736",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5006715"}:       "5006736",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5006715"}:                               "5006736",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5006715"}:    "5006736",
	{"Windows Server 2012", "5006732"}:                                                                    "5006739",
	{"Windows Server 2012 (Server Core installation)", "5006732"}:                                         "5006739",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5006728"}:                                            "5006743",
	{"Windows 7 for x64-based Systems Service Pack 1", "5006728"}:                                         "5006743",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5006728"}:                            "5006743",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5006728"}: "5006743",

	// 2021-Nov (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "5007233"}:                                            "5007236",
	{"Windows 7 for x64-based Systems Service Pack 1", "5007233"}:                                         "5007236",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5007233"}:                            "5007236",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5007233"}: "5007236",
	{"Windows 8.1 for 32-bit Systems", "5007255"}:                                                         "5007247",
	{"Windows 8.1 for x64-based Systems", "5007255"}:                                                      "5007247",
	{"Windows Server 2012 R2", "5007255"}:                                                                 "5007247",
	{"Windows Server 2012 R2 (Server Core installation)", "5007255"}:                                      "5007247",
	{"Windows Server 2012", "5007245"}:                                                                    "5007260",
	{"Windows Server 2012 (Server Core installation)", "5007245"}:                                         "5007260",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5007246"}:                                  "5007263",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5007246"}:       "5007263",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5007246"}:                               "5007263",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5007246"}:    "5007263",

	// 2021-Dec (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "5008282"}:                                            "5008244",
	{"Windows 7 for x64-based Systems Service Pack 1", "5008282"}:                                         "5008244",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5008282"}:                            "5008244",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5008282"}: "5008244",
	{"Windows 8.1 for 32-bit Systems", "5008285"}:                                                         "5008263",
	{"Windows 8.1 for x64-based Systems", "5008285"}:                                                      "5008263",
	{"Windows Server 2012 R2", "5008285"}:                                                                 "5008263",
	{"Windows Server 2012 R2 (Server Core installation)", "5008285"}:                                      "5008263",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5008271"}:                                  "5008274",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5008271"}:       "5008274",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5008271"}:                               "5008274",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5008271"}:    "5008274",
	{"Windows Server 2012", "5008255"}:                                                                    "5008277",
	{"Windows Server 2012 (Server Core installation)", "5008255"}:                                         "5008277",

	// 2022-Jan (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "5009619"}:                                                                    "5009586",
	{"Windows Server 2012 (Server Core installation)", "5009619"}:                                         "5009586",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5009621"}:                                            "5009610",
	{"Windows 7 for x64-based Systems Service Pack 1", "5009621"}:                                         "5009610",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5009621"}:                            "5009610",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5009621"}: "5009610",
	{"Windows 8.1 for 32-bit Systems", "5009595"}:                                                         "5009624",
	{"Windows 8.1 for x64-based Systems", "5009595"}:                                                      "5009624",
	{"Windows Server 2012 R2", "5009595"}:                                                                 "5009624",
	{"Windows Server 2012 R2 (Server Core installation)", "5009595"}:                                      "5009624",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5009601"}:                                  "5009627",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5009601"}:       "5009627",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5009601"}:                               "5009627",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5009601"}:    "5009627",

	// 2022-Feb (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5010403"}:                                  "5010384",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5010403"}:       "5010384",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5010403"}:                               "5010384",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5010403"}:    "5010384",
	{"Windows Server 2012", "5010412"}:                                                                    "5010392",
	{"Windows Server 2012 (Server Core installation)", "5010412"}:                                         "5010392",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5010422"}:                                            "5010404",
	{"Windows 7 for x64-based Systems Service Pack 1", "5010422"}:                                         "5010404",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5010422"}:                            "5010404",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5010422"}: "5010404",
	{"Windows 8.1 for 32-bit Systems", "5010395"}:                                                         "5010419",
	{"Windows 8.1 for x64-based Systems", "5010395"}:                                                      "5010419",
	{"Windows Server 2012 R2", "5010395"}:                                                                 "5010419",
	{"Windows Server 2012 R2 (Server Core installation)", "5010395"}:                                      "5010419",

	// 2022-Mar (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5011525"}:                                  "5011534",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5011525"}:       "5011534",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5011525"}:                               "5011534",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5011525"}:    "5011534",
	{"Windows Server 2012", "5011527"}:                                                                    "5011535",
	{"Windows Server 2012 (Server Core installation)", "5011527"}:                                         "5011535",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5011529"}:                                            "5011552",
	{"Windows 7 for x64-based Systems Service Pack 1", "5011529"}:                                         "5011552",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5011529"}:                            "5011552",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5011529"}: "5011552",
	{"Windows 8.1 for 32-bit Systems", "5011560"}:                                                         "5011564",
	{"Windows 8.1 for x64-based Systems", "5011560"}:                                                      "5011564",
	{"Windows Server 2012 R2", "5011560"}:                                                                 "5011564",
	{"Windows Server 2012 R2 (Server Core installation)", "5011560"}:                                      "5011564",

	// 2022-Apr (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "5012649"}:                                            "5012626",
	{"Windows 7 for x64-based Systems Service Pack 1", "5012649"}:                                         "5012626",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5012649"}:                            "5012626",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5012649"}: "5012626",
	{"Windows Server 2012", "5012666"}:                                                                    "5012650",
	{"Windows Server 2012 (Server Core installation)", "5012666"}:                                         "5012650",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5012632"}:                                  "5012658",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5012632"}:       "5012658",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5012632"}:                               "5012658",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5012632"}:    "5012658",
	{"Windows 8.1 for 32-bit Systems", "5012639"}:                                                         "5012670",
	{"Windows 8.1 for x64-based Systems", "5012639"}:                                                      "5012670",
	{"Windows Server 2012 R2", "5012639"}:                                                                 "5012670",
	{"Windows Server 2012 R2 (Server Core installation)", "5012639"}:                                      "5012670",

	// 2022-May (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5014006"}:                                  "5014010",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5014006"}:       "5014010",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5014006"}:                               "5014010",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5014006"}:    "5014010",
	{"Windows 8.1 for 32-bit Systems", "5014001"}:                                                         "5014011",
	{"Windows 8.1 for x64-based Systems", "5014001"}:                                                      "5014011",
	{"Windows Server 2012 R2", "5014001"}:                                                                 "5014011",
	{"Windows Server 2012 R2 (Server Core installation)", "5014001"}:                                      "5014011",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5013999"}:                                            "5014012",
	{"Windows 7 for x64-based Systems Service Pack 1", "5013999"}:                                         "5014012",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5013999"}:                            "5014012",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5013999"}: "5014012",
	{"Windows Server 2012", "5014018"}:                                                                    "5014017",
	{"Windows Server 2012 (Server Core installation)", "5014018"}:                                         "5014017",

	// 2022-Jun (SecurityOnly→MonthlyRollup)
	{"Windows 8.1 for 32-bit Systems", "5014746"}:                                                         "5014738",
	{"Windows 8.1 for x64-based Systems", "5014746"}:                                                      "5014738",
	{"Windows Server 2012 R2", "5014746"}:                                                                 "5014738",
	{"Windows Server 2012 R2 (Server Core installation)", "5014746"}:                                      "5014738",
	{"Windows Server 2012", "5014741"}:                                                                    "5014747",
	{"Windows Server 2012 (Server Core installation)", "5014741"}:                                         "5014747",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5014742"}:                                            "5014748",
	{"Windows 7 for x64-based Systems Service Pack 1", "5014742"}:                                         "5014748",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5014742"}:                            "5014748",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5014742"}: "5014748",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5014743"}:                                  "5014752",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5014743"}:       "5014752",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5014743"}:                               "5014752",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5014743"}:    "5014752",

	// 2022-Jul (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "5015862"}:                                            "5015861",
	{"Windows 7 for x64-based Systems Service Pack 1", "5015862"}:                                         "5015861",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5015862"}:                            "5015861",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5015862"}: "5015861",
	{"Windows Server 2012", "5015875"}:                                                                    "5015863",
	{"Windows Server 2012 (Server Core installation)", "5015875"}:                                         "5015863",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5015870"}:                                  "5015866",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5015870"}:       "5015866",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5015870"}:                               "5015866",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5015870"}:    "5015866",
	{"Windows 8.1 for 32-bit Systems", "5015877"}:                                                         "5015874",
	{"Windows 8.1 for x64-based Systems", "5015877"}:                                                      "5015874",
	{"Windows Server 2012 R2", "5015877"}:                                                                 "5015874",
	{"Windows Server 2012 R2 (Server Core installation)", "5015877"}:                                      "5015874",

	// 2022-Aug (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5016686"}:                                  "5016669",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5016686"}:       "5016669",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5016686"}:                               "5016669",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5016686"}:    "5016669",
	{"Windows Server 2012", "5016684"}:                                                                    "5016672",
	{"Windows Server 2012 (Server Core installation)", "5016684"}:                                         "5016672",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5016679"}:                                            "5016676",
	{"Windows 7 for x64-based Systems Service Pack 1", "5016679"}:                                         "5016676",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5016679"}:                            "5016676",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5016679"}: "5016676",
	{"Windows 8.1 for 32-bit Systems", "5016683"}:                                                         "5016681",
	{"Windows 8.1 for x64-based Systems", "5016683"}:                                                      "5016681",
	{"Windows Server 2012 R2", "5016683"}:                                                                 "5016681",
	{"Windows Server 2012 R2 (Server Core installation)", "5016683"}:                                      "5016681",

	// 2022-Sep (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5017371"}:                                  "5017358",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5017371"}:       "5017358",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5017371"}:                               "5017358",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5017371"}:    "5017358",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5017373"}:                                            "5017361",
	{"Windows 7 for x64-based Systems Service Pack 1", "5017373"}:                                         "5017361",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5017373"}:                            "5017361",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5017373"}: "5017361",
	{"Windows 8.1 for 32-bit Systems", "5017365"}:                                                         "5017367",
	{"Windows 8.1 for x64-based Systems", "5017365"}:                                                      "5017367",
	{"Windows Server 2012 R2", "5017365"}:                                                                 "5017367",
	{"Windows Server 2012 R2 (Server Core installation)", "5017365"}:                                      "5017367",
	{"Windows Server 2012", "5017377"}:                                                                    "5017370",
	{"Windows Server 2012 (Server Core installation)", "5017377"}:                                         "5017370",

	// 2022-Oct (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5018446"}:                                  "5018450",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5018446"}:       "5018450",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5018446"}:                               "5018450",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5018446"}:    "5018450",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5018479"}:                                            "5018454",
	{"Windows 7 for x64-based Systems Service Pack 1", "5018479"}:                                         "5018454",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5018479"}:                            "5018454",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5018479"}: "5018454",
	{"Windows Server 2012", "5018478"}:                                                                    "5018457",
	{"Windows Server 2012 (Server Core installation)", "5018478"}:                                         "5018457",
	{"Windows 8.1 for 32-bit Systems", "5018476"}:                                                         "5018474",
	{"Windows 8.1 for x64-based Systems", "5018476"}:                                                      "5018474",
	{"Windows Server 2012 R2", "5018476"}:                                                                 "5018474",
	{"Windows Server 2012 R2 (Server Core installation)", "5018476"}:                                      "5018474",

	// 2022-Nov (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "5020013"}:                                            "5020000",
	{"Windows 7 for x64-based Systems Service Pack 1", "5020013"}:                                         "5020000",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5020013"}:                            "5020000",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5020013"}: "5020000",
	{"Windows Server 2012", "5020003"}:                                                                    "5020009",
	{"Windows Server 2012 (Server Core installation)", "5020003"}:                                         "5020009",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5020005"}:                                  "5020019",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5020005"}:       "5020019",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5020005"}:                               "5020019",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5020005"}:    "5020019",
	{"Windows 8.1 for 32-bit Systems", "5020010"}:                                                         "5020023",
	{"Windows 8.1 for x64-based Systems", "5020010"}:                                                      "5020023",
	{"Windows RT 8.1", "5020010"}:                                                                         "5020023",
	{"Windows Server 2012 R2", "5020010"}:                                                                 "5020023",
	{"Windows Server 2012 R2 (Server Core installation)", "5020010"}:                                      "5020023",

	// 2022-Dec (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "5021303"}:                                                                    "5021285",
	{"Windows Server 2012 (Server Core installation)", "5021303"}:                                         "5021285",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5021293"}:                                  "5021289",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5021293"}:       "5021289",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5021293"}:                               "5021289",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5021293"}:    "5021289",
	{"Windows 7 for 32-bit Systems Service Pack 1", "5021288"}:                                            "5021291",
	{"Windows 7 for x64-based Systems Service Pack 1", "5021288"}:                                         "5021291",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5021288"}:                            "5021291",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5021288"}: "5021291",
	{"Windows 8.1 for 32-bit Systems", "5021296"}:                                                         "5021294",
	{"Windows 8.1 for x64-based Systems", "5021296"}:                                                      "5021294",
	{"Windows Server 2012 R2", "5021296"}:                                                                 "5021294",
	{"Windows Server 2012 R2 (Server Core installation)", "5021296"}:                                      "5021294",

	// 2023-Jan (SecurityOnly→MonthlyRollup)
	{"Windows 7 for 32-bit Systems Service Pack 1", "5022339"}:                                            "5022338",
	{"Windows 7 for x64-based Systems Service Pack 1", "5022339"}:                                         "5022338",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5022339"}:                            "5022338",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5022339"}: "5022338",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5022353"}:                                  "5022340",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5022353"}:       "5022340",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5022353"}:                               "5022340",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5022353"}:    "5022340",
	{"Windows Server 2012", "5022343"}:                                                                    "5022348",
	{"Windows Server 2012 (Server Core installation)", "5022343"}:                                         "5022348",
	{"Windows 8.1 for 32-bit Systems", "5022346"}:                                                         "5022352",
	{"Windows 8.1 for x64-based Systems", "5022346"}:                                                      "5022352",
	{"Windows RT 8.1", "5022346"}:                                                                         "5022352",
	{"Windows Server 2012 R2", "5022346"}:                                                                 "5022352",
	{"Windows Server 2012 R2 (Server Core installation)", "5022346"}:                                      "5022352",

	// 2023-Feb (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5022874"}:                            "5022872",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5022874"}: "5022872",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5022893"}:                                  "5022890",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5022893"}:       "5022890",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5022893"}:                               "5022890",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5022893"}:    "5022890",
	{"Windows Server 2012 R2", "5022894"}:                                                                 "5022899",
	{"Windows Server 2012 R2 (Server Core installation)", "5022894"}:                                      "5022899",
	{"Windows Server 2012", "5022895"}:                                                                    "5022903",
	{"Windows Server 2012 (Server Core installation)", "5022895"}:                                         "5022903",

	// 2023-Mar (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5023754"}:                                  "5023755",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5023754"}:       "5023755",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5023754"}:                               "5023755",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5023754"}:    "5023755",
	{"Windows Server 2012", "5023752"}:                                                                    "5023756",
	{"Windows Server 2012 (Server Core installation)", "5023752"}:                                         "5023756",
	{"Windows Server 2012 R2", "5023764"}:                                                                 "5023765",
	{"Windows Server 2012 R2 (Server Core installation)", "5023764"}:                                      "5023765",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5023759"}:                            "5023769",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5023759"}: "5023769",

	// 2023-Apr (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5025273"}:                                  "5025271",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5025273"}:       "5025271",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5025273"}:                               "5025271",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5025273"}:    "5025271",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5025277"}:                            "5025279",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5025277"}: "5025279",
	{"Windows Server 2012 R2", "5025288"}:                                                                 "5025285",
	{"Windows Server 2012 R2 (Server Core installation)", "5025288"}:                                      "5025285",
	{"Windows Server 2012", "5025272"}:                                                                    "5025287",
	{"Windows Server 2012 (Server Core installation)", "5025272"}:                                         "5025287",

	// 2023-May (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5026427"}:                                  "5026408",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5026427"}:       "5026408",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5026427"}:                               "5026408",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5026427"}:    "5026408",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5026426"}:                            "5026413",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5026426"}: "5026413",
	{"Windows Server 2012 R2", "5026409"}:                                                                 "5026415",
	{"Windows Server 2012 R2 (Server Core installation)", "5026409"}:                                      "5026415",
	{"Windows Server 2012", "5026411"}:                                                                    "5026419",
	{"Windows Server 2012 (Server Core installation)", "5026411"}:                                         "5026419",

	// 2023-Jun (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012 R2", "5027282"}:                                                                 "5027271",
	{"Windows Server 2012 R2 (Server Core installation)", "5027282"}:                                      "5027271",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5027256"}:                            "5027275",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5027256"}: "5027275",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5027277"}:                                  "5027279",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5027277"}:       "5027279",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5027277"}:                               "5027279",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5027277"}:    "5027279",
	{"Windows Server 2012", "5027281"}:                                                                    "5027283",
	{"Windows Server 2012 (Server Core installation)", "5027281"}:                                         "5027283",

	// 2023-Jul (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5028226"}:                                  "5028222",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5028226"}:       "5028222",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5028226"}:                               "5028222",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5028226"}:    "5028222",
	{"Windows Server 2012 R2", "5028223"}:                                                                 "5028228",
	{"Windows Server 2012 R2 (Server Core installation)", "5028223"}:                                      "5028228",
	{"Windows Server 2012", "5028233"}:                                                                    "5028232",
	{"Windows Server 2012 (Server Core installation)", "5028233"}:                                         "5028232",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5028224"}:                            "5028240",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5028224"}: "5028240",

	// 2023-Aug (SecurityOnly→MonthlyRollup)
	{"Windows Server 2012", "5029308"}:                                                                    "5029295",
	{"Windows Server 2012 (Server Core installation)", "5029308"}:                                         "5029295",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5029307"}:                            "5029296",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5029307"}: "5029296",
	{"Windows Server 2012 R2", "5029304"}:                                                                 "5029312",
	{"Windows Server 2012 R2 (Server Core installation)", "5029304"}:                                      "5029312",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5029301"}:                                  "5029318",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5029301"}:       "5029318",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5029301"}:                               "5029318",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5029301"}:    "5029318",

	// 2023-Sep (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5030261"}:                            "5030265",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5030261"}: "5030265",
	{"Windows Server 2012 R2", "5030287"}:                                                                 "5030269",
	{"Windows Server 2012 R2 (Server Core installation)", "5030287"}:                                      "5030269",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5030286"}:                                  "5030271",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5030286"}:       "5030271",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5030286"}:                               "5030271",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5030286"}:    "5030271",
	{"Windows Server 2012", "5030279"}:                                                                    "5030278",
	{"Windows Server 2012 (Server Core installation)", "5030279"}:                                         "5030278",

	// 2023-Oct (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5031441"}:                            "5031408",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5031441"}: "5031408",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5031411"}:                                  "5031416",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5031411"}:       "5031416",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5031411"}:                               "5031416",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5031411"}:    "5031416",
	{"Windows Server 2012 R2", "5031407"}:                                                                 "5031419",
	{"Windows Server 2012 R2 (Server Core installation)", "5031407"}:                                      "5031419",
	{"Windows Server 2012", "5031427"}:                                                                    "5031442",
	{"Windows Server 2012 (Server Core installation)", "5031427"}:                                         "5031442",

	// 2023-Nov (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5032250"}:                            "5032252",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5032250"}: "5032252",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5032248"}:                                  "5032254",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5032248"}:       "5032254",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5032248"}:                               "5032254",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5032248"}:    "5032254",

	// 2023-Dec (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5033427"}:                                  "5033422",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5033427"}:       "5033422",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5033427"}:                               "5033422",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5033427"}:    "5033422",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5033424"}:                            "5033433",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5033424"}: "5033433",

	// 2024-Jan (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5034167"}:                            "5034169",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5034167"}: "5034169",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2", "5034176"}:                                  "5034173",
	{"Windows Server 2008 for 32-bit Systems Service Pack 2 (Server Core installation)", "5034176"}:       "5034173",
	{"Windows Server 2008 for x64-based Systems Service Pack 2", "5034176"}:                               "5034173",
	{"Windows Server 2008 for x64-based Systems Service Pack 2 (Server Core installation)", "5034176"}:    "5034173",

	// 2024-Apr (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5036922"}:                            "5036967",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5036922"}: "5036967",

	// 2024-Aug (SecurityOnly→MonthlyRollup)
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1", "5041823"}:                            "5041838",
	{"Windows Server 2008 R2 for x64-based Systems Service Pack 1 (Server Core installation)", "5041823"}: "5041838",
}

// appendOrMergeSegment adds seg to an existing item whose content matches (determined by compare returning 0),
// or appends newItem if no match is found.

func (e extractor) collectKBs(o overriddenVulnerability, kbm map[string]microsoftkbTypes.KB) error {
	v, products := o.v, o.products
	for ri, r := range v.Remediations.Remediation {
		if r.Type != "Vendor Fix" {
			continue
		}
		for _, pid := range r.ProductID {
			productName, ok := products[pid]
			if !ok {
				return errors.Errorf("product ID %q not found in product tree for %s", pid, v.CVE)
			}
			if isCBLMarinerOrAzureLinux(productName) {
				continue
			}

			criterionProductName := o.vendorFixProductName(ri, productName)

			kbID := r.Description
			if !isAllDigits(kbID) {
				continue
			}

			kb := kbm[kbID]
			if kb.KBID == "" {
				kb.KBID = kbID
				kb.URL = fmt.Sprintf("https://support.microsoft.com/help/%s", kbID)
				kb.DataSource = sourceTypes.Source{
					ID:   sourceTypes.MicrosoftCVRF,
					Raws: e.r.Paths(),
				}
			}
			if !slices.Contains(kb.Products, criterionProductName) {
				kb.Products = append(kb.Products, criterionProductName)
			}
			kbm[kbID] = kb

			// Register the twin KB (Cumulative / Monthly Rollup counterpart of
			// a chain-less Delta / Security Only KB) so its Products list also
			// includes this product. The twin is referenced as an additional KB
			// criterion in buildDetections; ensuring its Products entry is
			// populated keeps detection-time product filtering consistent.
			if twinKBID, ok := kbCumulativeTwins[[2]string{criterionProductName, kbID}]; ok {
				tkb := kbm[twinKBID]
				if tkb.KBID == "" {
					tkb.KBID = twinKBID
					tkb.URL = fmt.Sprintf("https://support.microsoft.com/help/%s", twinKBID)
					tkb.DataSource = sourceTypes.Source{
						ID:   sourceTypes.MicrosoftCVRF,
						Raws: e.r.Paths(),
					}
				}
				if !slices.Contains(tkb.Products, criterionProductName) {
					tkb.Products = append(tkb.Products, criterionProductName)
				}
				kbm[twinKBID] = tkb
			}

			// Supercedence may list multiple KBs separated by commas or semicolons.
			// Comma-separated (e.g. "5017500, 5018858, 5018545") is common for .NET Framework products.
			// Semicolon-separated (e.g. "3181707; 3203838") appears in older (2016-2017) data.
			// Mixed formats (e.g. "MS16-016, 3124280; MS16-097, 3178034") also exist;
			// non-digit tokens (bulletin IDs) are filtered out by the isAllDigits check below.
			var supKBIDs []string
			for semiPart := range strings.SplitSeq(r.Supercedence, ";") {
				for commaPart := range strings.SplitSeq(semiPart, ",") {
					supKBIDs = append(supKBIDs, strings.TrimSpace(commaPart))
				}
			}
			for _, supKBID := range supKBIDs {
				if !isAllDigits(supKBID) {
					continue
				}

				skb := kbm[supKBID]
				if skb.KBID == "" {
					skb.KBID = supKBID
					skb.URL = fmt.Sprintf("https://support.microsoft.com/help/%s", supKBID)
					skb.DataSource = sourceTypes.Source{
						ID:   sourceTypes.MicrosoftCVRF,
						Raws: e.r.Paths(),
					}
				}
				if !slices.ContainsFunc(skb.SupersededBy, func(s microsoftkbSupersededByTypes.SupersededBy) bool {
					return s.KBID == kbID
				}) {
					skb.SupersededBy = append(skb.SupersededBy, microsoftkbSupersededByTypes.SupersededBy{KBID: kbID})
				}
				if !slices.Contains(skb.Products, criterionProductName) {
					skb.Products = append(skb.Products, criterionProductName)
				}
				kbm[supKBID] = skb
			}
		}
	}

	// Register the KBs an overrideAddVendorFix puts into KB criteria, as for
	// the twin KBs above, so that each has a record listing the product it is
	// added to.
	for _, i := range o.addedVendorFixes() {
		a := cvrfOverrides[i]
		if !isAllDigits(a.kbID) {
			continue
		}
		kb := kbm[a.kbID]
		if kb.KBID == "" {
			kb.KBID = a.kbID
			kb.URL = fmt.Sprintf("https://support.microsoft.com/help/%s", a.kbID)
			kb.DataSource = sourceTypes.Source{
				ID:   sourceTypes.MicrosoftCVRF,
				Raws: e.r.Paths(),
			}
		}
		if product := microsoftutil.NormalizeProductName(a.product); !slices.Contains(kb.Products, product) {
			kb.Products = append(kb.Products, product)
		}
		kbm[a.kbID] = kb
	}
	return nil
}

// isCBLMarinerOrAzureLinux returns true if the product name references CBL-Mariner or Azure Linux.
// These products are handled by the dedicated Azure Linux OVAL data source instead.
func isCBLMarinerOrAzureLinux(productName string) bool {
	return strings.Contains(productName, "CBL Mariner") ||
		strings.Contains(productName, "CBL-Mariner") ||
		strings.Contains(productName, "Azure Linux")
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}
