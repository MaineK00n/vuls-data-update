package cvrf

import (
	"fmt"
	"io/fs"
	"log/slog"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/fortinet/internal/fortinet"
	productpkg "github.com/MaineK00n/vuls-data-update/pkg/extract/fortinet/internal/product"
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	cweTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/cwe"
	detectionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	ccTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	referenceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/reference"
	severityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity"
	v31Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v31"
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
	cvrfTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/fortinet/cvrf"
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
		dir: filepath.Join(util.CacheDir(), "extract", "fortinet", "cvrf"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Extract Fortinet CVRF")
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
		var fetched cvrfTypes.CVRF
		if err := r.Read(path, args, &fetched); err != nil {
			return errors.Wrapf(err, "read %s", path)
		}

		data, err := extract(fetched, r.Paths())
		if err != nil {
			return errors.Wrapf(err, "extract %s", path)
		}

		y, err := fortinet.YearDir(string(data.ID))
		if err != nil {
			return errors.Wrapf(err, "year dir %s", path)
		}

		p, err := utilfilepath.Join(options.dir, "data", y, fmt.Sprintf("%s.json", data.ID))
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
		ID:   sourceTypes.FortinetCVRF,
		Name: new("Fortinet PSIRT Advisories (CVRF)"),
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

func extract(fetched cvrfTypes.CVRF, raws []string) (dataTypes.Data, error) {
	id := fetched.DocumentTracking.Identification.ID
	if id == "" {
		return dataTypes.Data{}, errors.New("documenttracking.identification.id is empty")
	}

	// Detection: a single untagged OR over the Known Affected products. The
	// status is shared across the advisory's CVEs, so it is not partitioned per
	// CVE. Versions are grouped per product — one criterion per CPE the product
	// may be recorded under, whose main CPE pins part/vendor/product (version
	// wildcard) and whose CPEMatches enumerate the exact affected versions; a
	// product with several CPEs is a nested OR of its criterions.
	//
	// CVRF carries a single product status whose only observed type across the
	// corpus is "Known Affected". Advisories without it — the 2012-2022
	// historical corpus — fall back to the embedded supplement table (see
	// supplement.go); those in neither are content-only. Any other type is
	// unexpected — fail loudly rather than silently emit no detection.
	var criteria criteriaTypes.Criteria
	switch status := fetched.Vulnerability.ProductStatuses.Status; status.Type {
	case "Known Affected":
		// The symmetric counterpart of the products-without-a-type guard
		// below: a typed status that lists no products never occurs in the
		// corpus, and letting it through would silently emit no detection
		// for an advisory that claims to have an affected set. (A missing
		// or empty product_tree needs no extra guard here — every listed
		// product then fails tree resolution below.)
		if len(status.ProductID) == 0 {
			return dataTypes.Data{}, errors.Errorf("product status type %q lists no products", status.Type)
		}
		c, err := knownAffectedCriteria(id, status.ProductID, buildProductMap(fetched))
		if err != nil {
			return dataTypes.Data{}, errors.Wrap(err, "build known affected criteria")
		}
		criteria = c
	case "":
		// No product status type. A typed status is the only thing that lists
		// products, so a missing type must come with no products; products
		// without a type would be an affected set we cannot classify and is
		// treated as unexpected rather than dropped.
		if len(status.ProductID) > 0 {
			return dataTypes.Data{}, errors.Errorf("product status lists %d product(s) but has no type", len(status.ProductID))
		}
		c, err := supplementCriteria(supplementTable, id)
		if err != nil {
			return dataTypes.Data{}, errors.Wrap(err, "build supplement criteria")
		}
		criteria = c
	default:
		return dataTypes.Data{}, errors.Errorf("unexpected product status type %q (expected %q or none)", status.Type, "Known Affected")
	}

	// The advisory and its vulnerabilities share the same segment (the cpe
	// ecosystem, untagged) — CVRF emits a single untagged detection, so there is
	// no per-CVE partitioning to distinguish them.
	var (
		detections []detectionTypes.Detection
		segs       []segmentTypes.Segment
	)
	if len(criteria.Criterions) > 0 || len(criteria.Criterias) > 0 {
		detections = []detectionTypes.Detection{{
			Ecosystem: ecosystemTypes.EcosystemTypeCPE,
			Conditions: []conditionTypes.Condition{{
				Criteria: criteria,
			}},
		}}
		segs = []segmentTypes.Segment{{Ecosystem: ecosystemTypes.EcosystemTypeCPE}}
	}

	// CVRF carries a single advisory-level CVSS score, CWE set and reference
	// list shared across all the advisory's CVEs (e.g. FG-IR-20-104's 9.8 is
	// the advisory aggregate, not any one CVE's score). Place them on the
	// advisory; the CVEs are emitted as an ID-only enumeration. Mirrors the
	// jvn/feed/detail layout (advisory holds severity/cwe/references, the
	// vulnerabilities are CVE-ID rows).
	severity, err := advisorySeverity(fetched)
	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "advisory severity")
	}

	var vulns []vulnerabilityTypes.Vulnerability
	for _, cve := range fetched.Vulnerability.CVE {
		if cve == "" {
			continue
		}
		// A cve[] entry is a bare CVE ID everywhere in the corpus except the
		// three known FG-IR-14-010 entries normalized via cveEntryFixups;
		// anything else is a new upstream shape and fails the extract rather
		// than emitting a junk vulnerability ID (or a silently mis-normalized
		// one).
		id, ok := cveEntryFixups[cve]
		if !ok {
			id = cve
		}
		if !cveIDPattern.MatchString(id) {
			return dataTypes.Data{}, errors.Errorf("unexpected cve entry. expected: bare CVE ID or a known fixup, actual: %q", cve)
		}
		if slices.ContainsFunc(vulns, func(v vulnerabilityTypes.Vulnerability) bool {
			return v.Content.ID == vulnerabilityContentTypes.VulnerabilityID(id)
		}) {
			continue
		}
		vulns = append(vulns, vulnerabilityTypes.Vulnerability{
			Content:  vulnerabilityContentTypes.Content{ID: vulnerabilityContentTypes.VulnerabilityID(id)},
			Segments: segs,
		})
	}

	return dataTypes.Data{
		ID: dataTypes.RootID(id),
		Advisories: []advisoryTypes.Advisory{{
			Content: advisoryContentTypes.Content{
				ID:          advisoryContentTypes.AdvisoryID(id),
				Title:       fetched.DocumentTitle,
				Description: noteText(fetched, "Summary"),
				Severity:    severity,
				CWE:         advisoryCWE(fetched),
				References:  advisoryReferences(fetched, id),
				Published:   utiltime.Parse([]string{"2006-01-02T15:04:05", time.RFC3339}, fetched.DocumentTracking.InitialReleaseDate),
				Modified:    utiltime.Parse([]string{"2006-01-02T15:04:05", time.RFC3339}, fetched.DocumentTracking.CurrentReleaseDate),
			},
			Segments: segs,
		}},
		Vulnerabilities: vulns,
		Detections:      detections,
		DataSource: sourceTypes.Source{
			ID:   sourceTypes.FortinetCVRF,
			Raws: raws,
		},
	}, nil
}

// productVersion is a resolved CVRF product_tree leaf: the product name and the
// raw version-branch name (which sometimes carries a product-name prefix).
type productVersion struct {
	productName string
	version     string
}

// buildProductMap walks the fixed three-level CVRF product tree
// (vendor → product name → product version) and maps each leaf product_id to
// its product name and version branch name.
func buildProductMap(fetched cvrfTypes.CVRF) map[string]productVersion {
	m := make(map[string]productVersion)
	for _, pn := range fetched.ProductTree.Branch.Branch {
		for _, pv := range pn.Branch {
			if pv.FullProductName.ProductID != "" {
				m[pv.FullProductName.ProductID] = productVersion{productName: pn.Name, version: pv.Name}
			}
		}
	}
	return m
}

// knownAffectedCriteria resolves the Known Affected product_ids into an OR
// with one CPE criterion per CPE a product may be recorded under (see
// productpkg.Resolve): the CPE (version wildcard) as the main CPE, with the
// exact affected versions, baked into that CPE, enumerated in CPEMatches. With
// a non-empty CPEMatches the "no narrowing" path is closed, so a query with a
// concrete version matches only when it is one of the enumerated versions —
// the wildcard main CPE does not over-detect the whole product. (A
// version-less query still follows the usual cpecriterion semantics: ANY
// matches, NA is version-unconfirmed.) A product with several CPEs is a
// nested OR of its criterions (see productCriteria).
//
// Only concrete versions produce comparable criteria. CVRF enumerates affected
// versions explicitly, so a coarse train (e.g. "5.0" for FortiOS) is dropped rather
// than ranged-over: ranging "5.0" would cover all 5.0.x and over-detect.
// Exact-vs-train is decided per product (productpkg.IsExactVersion), since a few
// products version their releases with two components. Because detection ORs
// the CVRF and CSAF datasets, the companion CSAF source supplies the precise
// ranges for the advisories present there, and the exact CVRF enumeration
// covers the rest.
//
// A named affected product or version this extractor cannot convert
// is preserved as unconverted. A version is checked before the train drop, so
// one the product's comparator does not parse ("7.x", "unknown", or none
// when the branch names only the product) is kept unconverted, even one that
// a reader would take for a train: only a train that parses is dropped.
// Missing product references and invalid CPE definitions still fail.
func knownAffectedCriteria(advisoryID string, productIDs []string, prodMap map[string]productVersion) (criteriaTypes.Criteria, error) {
	type product struct {
		cpes     []string
		versions []string // exact versions, deduped
	}
	products := make(map[string]product)
	var order []string // product names in first-seen order
	var criterions [][]criterionTypes.Criterion
	// Two product IDs may name the same product and version, which the
	// converted versions dedupe below: so are the unconverted criteria.
	appendUnconverted := func(name, version string) {
		c := productpkg.UnconvertedCriterion(name, version)
		if !slices.ContainsFunc(criterions, func(cns []criterionTypes.Criterion) bool {
			return len(cns) == 1 && criterionTypes.Compare(cns[0], c) == 0
		}) {
			criterions = append(criterions, []criterionTypes.Criterion{c})
		}
	}
	for _, pid := range productIDs {
		pv, ok := prodMap[pid]
		if !ok || strings.TrimSpace(pv.productName) == "" {
			return criteriaTypes.Criteria{}, errors.Errorf("known affected %q has no product name in the tree", pid)
		}

		// The version branch name occasionally carries the product name as a
		// prefix (e.g. "FortiSandbox Cloud 24"); strip it to leave the bare
		// version token. A branch that runs on past the name without a space
		// converts as well when the rest is a release of the product
		// ("FortiOS7.0.4"), but is otherwise not the name and a version
		// ("FortiOS-6K7K 7.0.4", or "FortiSwitchManager 7.0.1" under
		// FortiSwitch): an unconverted criterion records such a branch whole,
		// as published, without the product name again. name and published
		// are what an unconverted criterion records.
		name, published := strings.TrimSpace(pv.productName), strings.TrimSpace(pv.version)
		version := published
		if rest, ok := strings.CutPrefix(published, name); ok {
			version = strings.TrimSpace(rest)
			if r, _ := utf8.DecodeRuneInString(rest); rest == "" || unicode.IsSpace(r) {
				published = version
			} else {
				name = ""
			}
		}
		cpes, rt, ok := productpkg.Resolve(pv.productName)
		if !ok {
			slog.Warn("could not convert affected Fortinet product", "advisory", advisoryID, "product_id", pid, "product", pv.productName, "version", published)
			appendUnconverted(name, published)
			continue
		}

		// The version is spelled as Fortinet's release notes spell it
		// (productpkg.NormalizeVersion): a baked version is matched by CPE
		// name, so FortiSASE "26.3.1_a" baked as written would never match the
		// 26.3.1.a a scanner reports.
		ver := productpkg.NormalizeVersion(rt, version)
		// A milestone of FortiSASE's Mature track is read as the milestone
		// (see matureTrackPattern).
		if m := matureTrackPattern.FindStringSubmatch(ver); m != nil && productpkg.NonNumericVersioned(rt) {
			ver = m[1]
		}
		// A version the product's comparator does not parse is no release a
		// scanner reports, so a baked CPE would match nothing. It is kept as
		// published in an unconverted criterion instead.
		if err := productpkg.ValidateVersion(rt, ver); err != nil {
			slog.Warn("could not convert affected Fortinet version", "advisory", advisoryID, "product_id", pid, "err", err.Error())
			appendUnconverted(name, published)
			continue
		}
		if !productpkg.IsExactVersion(pv.productName, ver) {
			// Coarse trains are dropped by design (rationale in the function
			// comment above); only exact versions are enumerated. What counts as
			// exact depends on the product's version arity (see
			// productpkg.IsExactVersion): "7.166" is an exact IPS Engine build but
			// "7.4" is a FortiOS train.
			continue
		}
		p, ok := products[pv.productName]
		if !ok {
			p.cpes = cpes
			order = append(order, pv.productName)
		}
		// Since 2026-12 the CVRF zero-pads some releases: FortiDDoS
		// "05.01.00" for the 5.1.0 it listed before and the advisory's page
		// scopes as "5.1 all versions". A baked version is matched by CPE
		// name, so the release is also baked unpadded
		// (productpkg.UnpaddedVersion) beside the spelling the advisory
		// gives, and a release listed in both spellings is baked once each.
		unpadded, err := productpkg.UnpaddedVersion(rt, ver)
		if err != nil {
			return criteriaTypes.Criteria{}, errors.Wrapf(err, "unpad concrete version %q of known affected %q", ver, pid)
		}
		for _, v := range []string{ver, unpadded} {
			if !slices.Contains(p.versions, v) {
				p.versions = append(p.versions, v)
			}
		}
		products[pv.productName] = p
	}

	for _, name := range order {
		p := products[name]
		cns := make([]criterionTypes.Criterion, 0, len(p.cpes))
		for _, cpe := range p.cpes {
			baked := make([]ccTypes.CPE, 0, len(p.versions))
			for _, v := range p.versions {
				b, err := productpkg.BakeVersion(cpe, v)
				if err != nil {
					return criteriaTypes.Criteria{}, errors.Wrapf(err, "bake version %q for %q", v, name)
				}
				baked = append(baked, ccTypes.CPE(b))
			}
			cns = append(cns, criterionTypes.Criterion{
				Type: criterionTypes.CriterionTypeCPE,
				CPE: &ccTypes.Criterion{
					Vulnerable: true,
					FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
					CPE:        ccTypes.CPE(cpe),
					CPEMatches: baked,
				},
			})
		}
		criterions = append(criterions, cns)
	}
	return productCriteria(criterions), nil
}

// productCriteria ORs the criterions of each product: a product with one
// criterion joins the OR directly, and a product with several (one per CPE it
// may be recorded under) joins as a nested OR of them, so each product stays
// one unit even where two products share a CPE.
func productCriteria(products [][]criterionTypes.Criterion) criteriaTypes.Criteria {
	c := criteriaTypes.Criteria{Operator: criteriaTypes.CriteriaOperatorTypeOR}
	for _, cns := range products {
		switch len(cns) {
		case 0:
		case 1:
			c.Criterions = append(c.Criterions, cns[0])
		default:
			c.Criterias = append(c.Criterias, criteriaTypes.Criteria{
				Operator:   criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: cns,
			})
		}
	}
	return c
}

// advisorySeverity returns the advisory's CVSS severity. CVRF carries a single
// advisory-level scoreset (shared across the advisory's CVEs), so it lives on
// the advisory rather than on each vulnerability.
func advisorySeverity(fetched cvrfTypes.CVRF) ([]severityTypes.Severity, error) {
	vec := fetched.Vulnerability.CVSSScoreSets.ScoreSetV3.VectorV3
	if vec == "" {
		// No score → no severity.
		return nil, nil
	}
	// Every non-empty vector across the corpus is a CVSS 3.1 vector that parses
	// cleanly, so an empty or 3.1 vector are the only expected shapes: a parse
	// failure or any other version is unexpected and fails the extract rather
	// than being silently dropped.
	if !strings.HasPrefix(vec, "CVSS:3.1/") {
		return nil, errors.Errorf("unexpected cvss vector %q (expected CVSS:3.1/ or empty)", vec)
	}
	c, err := v31Types.Parse(vec)
	if err != nil {
		return nil, errors.Wrapf(err, "parse cvss vector %q", vec)
	}
	return []severityTypes.Severity{{Type: severityTypes.SeverityTypeCVSSv31, Source: "fortiguard.fortinet.com", CVSSv31: c}}, nil
}

// matureTrackPattern is a milestone of FortiSASE's Mature track as the CVRF
// of FG-IR-26-267 and 268 spells it, "25.4.b_mature": the milestone, which it
// captures, and the track joined by "_". The FortiSASE Feature and Mature
// Release Notes name a milestone released on both tracks by the milestone and
// the track ("25.4.b Feature", "25.4.b Mature"). A version has no place for
// the track, so the release is read as its milestone, which both advisories
// list beside it. An advisory listing only the Mature release would match an
// instance of either track at that milestone. Only this shape is read: the
// track joined to any other release ("26.2.1_mature", "25.4.b.1_mature") or
// another track ("25.4.b_feature") fails the version validation.
//
// It is read here and not in productpkg.NormalizeVersion, which the CSAF
// extractor shares: CSAF also lists not-affected products, where the
// milestone would clear the other track's release, or stand both affected
// and not affected beside a listed 25.4.b.
var matureTrackPattern = regexp.MustCompile(`^(\d+\.\d+\.[a-z])_mature$`)

// cwePattern matches the CWE identifiers Fortinet embeds inline in the Summary
// note, in any of the observed forms: "[CWE-200]", "(CWE-415)", "[CWE-78 ]".
var cwePattern = regexp.MustCompile(`CWE-\d+`)

// cveEntryFixups maps the three malformed cve[] entries of FG-IR-14-010 — the
// only non-bare entries in the whole corpus — to their CVE IDs. The fixup is
// keyed on the exact malformed string, not applied as a lenient pattern: a
// pattern that recovers "the" CVE ID from arbitrary junk would silently
// mis-handle a future malformed shape (e.g. keep only the first of two IDs in
// one entry), while an unknown shape here fails the extract loudly instead.
var cveEntryFixups = map[string]string{
	"CVE-2014-2721 password issue":         "CVE-2014-2721",
	"CVE-<br />2014-2722 key issue":        "CVE-2014-2722",
	"CVE-<br />2014-2723 permission issue": "CVE-2014-2723",
}

// cveIDPattern is the shape every (fixed-up) cve[] entry must have: a bare
// CVE ID (the sequence part has four or more digits).
var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// urlCandidatePattern finds candidate http(s) URL substrings in a CVRF
// reference value. The values are messy and the URL is not always at the start:
// it can sit behind a citation marker ("[1] https://…", "- https://…",
// "1. https://…"), inside prose ("…see the link: https://…"), or wrapped in
// HTML ("<p>https://…</p>", "<a href=\"…\">…</a>"). Matching the URL substring
// directly — stopping at whitespace, quotes and angle brackets — pulls it out of
// every such form (including href-only anchors); a few values are non-URL free
// text and match nothing. extractReferenceURLs then validates each candidate
// with url.Parse.
var urlCandidatePattern = regexp.MustCompile(`https?://[^\s"'<>]+`)

// extractReferenceURLs returns the well-formed http(s) URLs in a CVRF reference
// value: each urlCandidatePattern match that url.Parse accepts with an
// http/https scheme and a host. Free text and malformed candidates yield
// nothing.
func extractReferenceURLs(s string) []string {
	var urls []string
	for _, cand := range urlCandidatePattern.FindAllString(s, -1) {
		u, err := url.Parse(cand)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		urls = append(urls, cand)
	}
	return urls
}

// advisoryCWE extracts CWE identifiers from the Summary note text. Unlike CSAF,
// CVRF carries no structured CWE field, so they are recovered from the prose;
// the result is advisory-level (the Summary describes the whole advisory).
func advisoryCWE(fetched cvrfTypes.CVRF) []cweTypes.CWE {
	matches := cwePattern.FindAllString(noteText(fetched, "Summary"), -1)
	if len(matches) == 0 {
		return nil
	}
	// Dedupe the CWE IDs (a handful at most). The output order does not matter
	// here — cwe.CWE.Sort() normalises it during util.Write — so no sort is
	// needed.
	var ids []string
	for _, m := range matches {
		if !slices.Contains(ids, m) {
			ids = append(ids, m)
		}
	}
	return []cweTypes.CWE{{Source: "fortiguard.fortinet.com", CWE: ids}}
}

// advisoryReferences returns the advisory's references: the canonical PSIRT URL
// and any http(s) URLs extracted from the CVRF reference entries (which are
// advisory-wide, not per-CVE), deduped. Output ordering is normalized by Sort().
func advisoryReferences(fetched cvrfTypes.CVRF, id string) []referenceTypes.Reference {
	rs := []referenceTypes.Reference{{
		Source: "fortiguard.fortinet.com",
		URL:    fmt.Sprintf("https://fortiguard.fortinet.com/psirt/%s", id),
	}}
	for _, r := range fetched.Vulnerability.References.Reference {
		for _, u := range extractReferenceURLs(r.URL) {
			if !slices.ContainsFunc(rs, func(x referenceTypes.Reference) bool { return x.URL == u }) {
				rs = append(rs, referenceTypes.Reference{Source: "fortiguard.fortinet.com", URL: u})
			}
		}
	}
	return rs
}

func noteText(fetched cvrfTypes.CVRF, title string) string {
	for _, n := range fetched.DocumentNotes.Note {
		if n.Title == title {
			return strings.TrimSpace(n.Text)
		}
	}
	return ""
}
