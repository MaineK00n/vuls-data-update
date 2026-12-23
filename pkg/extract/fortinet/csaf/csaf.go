package csaf

import (
	"cmp"
	"fmt"
	"hash/fnv"
	"io/fs"
	"log/slog"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"
	numericVersion "github.com/vulsio/go-fortinet-version/numeric"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/fortinet/internal/fortinet"
	"github.com/MaineK00n/vuls-data-update/pkg/extract/fortinet/internal/product"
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
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	referenceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/reference"
	remediationTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/remediation"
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
	csafTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/fortinet/csaf"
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
		dir: filepath.Join(util.CacheDir(), "extract", "fortinet", "csaf"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Extract Fortinet CSAF")
	if err := filepath.WalkDir(args, func(path string, d fs.DirEntry, err error) error {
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
		var fetched csafTypes.CSAF
		if err := r.Read(path, args, &fetched); err != nil {
			return errors.Wrapf(err, "read %s", path)
		}

		if err := fixProductTree(&fetched); err != nil {
			return errors.Wrapf(err, "fix product tree %s", path)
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
		return errors.Wrapf(err, "walk %s", args)
	}

	if err := util.Write(filepath.Join(options.dir, "datasource.json"), datasourceTypes.DataSource{
		ID:   sourceTypes.FortinetCSAF,
		Name: new("Fortinet PSIRT Advisories (CSAF)"),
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

// productRef is a product_tree leaf's ancestor product name plus the version
// expression carried in its branch name (the part after "<product>/"). The name
// is resolved to a CPE at the use site (toCriterions), which also checks it
// against the whitelist (see unconvertibleProductError).
type productRef struct {
	productName string
	versionExp  string
}

// keyAcc accumulates one vulnerability key — a CVE, or the advisory ID when a
// CSAF vulnerability object carries no CVE (a few older Fortinet advisories are
// published without one). description/cwe/references/workarounds are CVE-level
// (shared across the key). The rest is scoped to products: collection records,
// as read from the CSAF, whether each listed product is affected and which
// profile it gets; emit groups the products by profile, into one segment /
// condition / Vulnerability record each, and converts both to the output
// types. String slices are deduped on emit.
type keyAcc struct {
	description string
	cwe         []string
	references  []string
	workarounds []string
	products    map[string]productStatus // listed product_id → what the CSAF says of it
}

// productStatus is what the CSAF says of one product of a key: whether it is
// listed known_affected or known_not_affected, and the profile it gets. A
// known_not_affected product is emitted as a not-affected criterion beside the
// affected ones of its profile, the way the Ubuntu and Debian extractors carry
// theirs, so a key whose products are all not affected still has a segment.
type productStatus struct {
	affected bool
	profile  profile
}

// profile is the content CSAF scopes to products, which may therefore differ
// between the products of one key — the severity (CVSS vector + vendor
// impact) and the mitigation, held as read so that it compares and keys a
// map. CSAF scopes scores to .products, and threats and remediations to
// .product_ids, so each product gets the score, impact and mitigation that
// list it (see vulnProfile); Fortinet replicates one CVE across one object per
// product family. Today every family shares the same profile, so a key has a
// single profile and the per-CVE output is unchanged — but distinct profiles
// (which CSAF permits) split into separate segments/conditions rather than
// being over-attributed to every product.
type profile struct {
	cvss       string // CVSS v3.1 vector, empty when no score lists the product
	impact     string // empty when no impact threat covers the product
	mitigation string // text of the "mitigation" remediation, empty when none lists the product
}

// hash returns a digest of the profile, telling the profiles of one key apart
// in their tags.
func (p profile) hash() uint32 {
	h := fnv.New32a()
	// hash.Hash.Write is documented never to return an error.
	_, _ = fmt.Fprintf(h, "%s\x00%s\x00%s", p.cvss, p.impact, p.mitigation)
	return h.Sum32()
}

// mitigations converts the profile to the Mitigations of its Vulnerability
// record: one for the mitigation the profile has, so none for a profile
// without one.
func (p profile) mitigations() []remediationTypes.Remediation {
	if p.mitigation == "" {
		return nil
	}
	return []remediationTypes.Remediation{{Source: "fortiguard.fortinet.com", Description: p.mitigation}}
}

// severities converts the profile to the severities of its Vulnerability
// record: one for each of the CVSS vector and the impact the profile has, so
// none for a profile with neither. The CVSS vector is parsed here, once; a
// vector that does not parse is malformed upstream data and hard-errors rather
// than being dropped.
func (p profile) severities() ([]severityTypes.Severity, error) {
	var ss []severityTypes.Severity
	if p.cvss != "" {
		c, err := v31Types.Parse(p.cvss)
		if err != nil {
			return nil, errors.Wrapf(err, "parse cvss vector %q", p.cvss)
		}
		ss = append(ss, severityTypes.Severity{Type: severityTypes.SeverityTypeCVSSv31, Source: "fortiguard.fortinet.com", CVSSv31: c})
	}
	if p.impact != "" {
		ss = append(ss, severityTypes.Severity{Type: severityTypes.SeverityTypeVendor, Source: "fortiguard.fortinet.com", Vendor: new(p.impact)})
	}
	return ss, nil
}

func extract(fetched csafTypes.CSAF, raws []string) (dataTypes.Data, error) {
	id := fetched.Document.Tracking.ID
	if id == "" {
		return dataTypes.Data{}, errors.New("document.tracking.id is empty")
	}

	refMap, err := buildProductRefs(id, fetched.ProductTree.Branches)
	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "build product refs")
	}

	// Merge the per-family CSAF vulnerability objects by key (CVE, or advisory
	// ID when a object has no CVE), distributing each score / impact to the
	// products it names, known_affected or known_not_affected, and grouping
	// products by profile. Product references are read as CSAF has them,
	// product_ids; the Fortinet spelling is rewritten to that by
	// fixProductTree.
	accs := make(map[string]*keyAcc)
	for _, v := range fetched.Vulnerabilities {
		key := v.CVE
		if key == "" {
			key = id
		}
		a := accs[key]
		if a == nil {
			a = &keyAcc{products: make(map[string]productStatus)}
			accs[key] = a
		}

		if a.description == "" {
			a.description = noteText(v.Notes, "Summary")
		}
		if v.CWE != nil && v.CWE.ID != "" {
			a.cwe = append(a.cwe, v.CWE.ID)
		}
		if w := noteText(v.Notes, "Workarounds"); !placeholderNote(w) {
			a.workarounds = append(a.workarounds, w)
		}
		for _, r := range v.References {
			// A single reference.url sometimes packs several URLs separated by
			// CRLF/whitespace; emit one Reference per URL.
			a.references = append(a.references, strings.Fields(r.URL)...)
		}

		// Every object lists its products as known_affected or
		// known_not_affected; one listing neither would carry a profile no
		// product gets, so that hard-errors. A product_id listed twice (a few
		// trees define a leaf twice) is one product; listed with two statuses or
		// getting two profiles, it would contradict itself, so that hard-errors
		// rather than picking one.
		if len(v.ProductStatus.KnownAffected) == 0 && len(v.ProductStatus.KnownNotAffected) == 0 {
			return dataTypes.Data{}, errors.Errorf("vulnerability object lists neither known_affected nor known_not_affected products (advisory %s, %s)", id, key)
		}
		// Fortinet uses no other product_status category (546 CSAF advisories
		// as of 2026-09). A product listed under one would be dropped unnoticed
		// — fixed releases moved out of known_not_affected, say, taking their
		// not-affected criterions with them — so any of them hard-errors.
		for name, pids := range map[string][]csafTypes.ProductID{
			"first_affected":      v.ProductStatus.FirstAffected,
			"first_fixed":         v.ProductStatus.FirstFixed,
			"fixed":               v.ProductStatus.Fixed,
			"last_affected":       v.ProductStatus.LastAffected,
			"recommended":         v.ProductStatus.Recommended,
			"under_investigation": v.ProductStatus.UnderInvestigation,
		} {
			if len(pids) > 0 {
				return dataTypes.Data{}, errors.Errorf("unexpected product_status.%s %q (advisory %s, %s)", name, pids, id, key)
			}
		}
		// Each score, and each impact scoped to products, is read for the
		// listed products it names (see vulnProfile). One naming none of them —
		// filed in the wrong object, say — would be read for no product and its
		// severity lost unnoticed, now that a product may lack a score or an
		// impact, so that hard-errors.
		listed := slices.Concat(v.ProductStatus.KnownAffected, v.ProductStatus.KnownNotAffected)
		reachesListed := func(pids []csafTypes.ProductID) bool {
			return slices.ContainsFunc(pids, func(pid csafTypes.ProductID) bool { return slices.Contains(listed, pid) })
		}
		for _, sc := range v.Scores {
			if !reachesListed(sc.Products) {
				return dataTypes.Data{}, errors.Errorf("score of %q names none of the listed products (products: %q, listed: %q) (advisory %s)", key, sc.Products, listed, id)
			}
		}
		for _, t := range v.Threats {
			if t.Category == "impact" && len(t.ProductIDs) > 0 && !reachesListed(t.ProductIDs) {
				return dataTypes.Data{}, errors.Errorf("impact of %q names none of the listed products (product_ids: %q, listed: %q) (advisory %s)", key, t.ProductIDs, listed, id)
			}
		}
		// A mitigation is read the same way, so one naming none of the listed
		// products would be dropped unnoticed as well.
		for _, rem := range v.Remediations {
			if rem.Category == "mitigation" && !reachesListed(rem.ProductIDs) {
				return dataTypes.Data{}, errors.Errorf("mitigation of %q names none of the listed products (product_ids: %q, listed: %q) (advisory %s)", key, rem.ProductIDs, listed, id)
			}
		}
		for _, l := range []struct {
			pids     []csafTypes.ProductID
			affected bool
		}{
			{pids: v.ProductStatus.KnownAffected, affected: true},
			{pids: v.ProductStatus.KnownNotAffected, affected: false},
		} {
			for _, pid := range l.pids {
				p, err := vulnProfile(v, string(pid))
				if err != nil {
					return dataTypes.Data{}, errors.Wrapf(err, "profile of %q for advisory %s, %s", string(pid), id, key)
				}
				ps := productStatus{affected: l.affected, profile: p}
				if prev, ok := a.products[string(pid)]; ok && prev != ps {
					return dataTypes.Data{}, errors.Errorf("product %q is listed twice, contradicting itself (%+v, %+v) (advisory %s, %s)", string(pid), prev, ps, id, key)
				}
				a.products[string(pid)] = ps
			}
		}
		for _, rem := range v.Remediations {
			switch rem.Category {
			case "vendor_fix":
				// The fix — the upgrade target, e.g. "FortiOS 7.4: Upgrade to
				// 7.4.8" — is already encoded structurally in the detection version
				// range, and the CVRF extractor likewise carries no fix text. Don't
				// duplicate it as a mitigation: it is the fix, not a mitigation or
				// workaround, and the schema has no fix bucket.
			case "mitigation":
				// A measure short of the fix, e.g. the FortiGuard IPS virtual
				// patch of FG-IR-26-157. Its text is carried per product: it
				// is part of the profile of each product it lists (vulnProfile)
				// and emitted as the Mitigations of that profile's
				// Vulnerability record, so a mitigation for one family does
				// not reach the others. This case only admits the category.
				// "workaround", "no_fix_planned" and "none_available" have not
				// appeared in the corpus and stay in default, so the first one
				// is routed deliberately.
			default:
				return dataTypes.Data{}, errors.Errorf("unexpected remediation category %q (advisory %s, %s)", rem.Category, id, key)
			}
		}
	}

	var (
		vulns      []vulnerabilityTypes.Vulnerability
		conditions []conditionTypes.Condition
		segments   []segmentTypes.Segment
	)
	for key, a := range accs {
		// Group the products' criterions by profile. Iteration order is
		// irrelevant: each tag is derived from the profile itself (below), and
		// util.Write re-sorts every output slice by a content-based total order,
		// so the append order never reaches the output.
		type group struct {
			criterions []criterionTypes.Criterion
			criterias  []criteriaTypes.Criteria
		}
		profiles := make(map[profile]*group)
		for pid, ps := range a.products {
			cns, err := toCriterions(pid, refMap)
			if err != nil {
				var conversionErr *unconvertibleProductError
				if !ps.affected || !errors.As(err, &conversionErr) {
					return dataTypes.Data{}, errors.Wrapf(err, "resolve product %q (advisory %s, %s)", pid, id, key)
				}
				ref := refMap[pid]
				slog.Warn("could not convert affected Fortinet product or version", "advisory", id, "vulnerability", key, "product_id", pid, "err", err.Error())
				cns = []criterionTypes.Criterion{product.UnconvertedCriterion(ref.productName, ref.versionExp)}
			}
			if !ps.affected {
				for _, cn := range cns {
					cn.CPE.Vulnerable = false
					cn.CPE.FixStatus = &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassNotAffected}
				}
			}
			g := profiles[ps.profile]
			if g == nil {
				g = &group{}
				profiles[ps.profile] = g
			}
			// A product recorded under several CPEs is one OR of its criterions,
			// so each product stays one unit even where two products share a CPE.
			switch len(cns) {
			case 1:
				g.criterions = append(g.criterions, cns[0])
			default:
				g.criterias = append(g.criterias, criteriaTypes.Criteria{
					Operator:   criteriaTypes.CriteriaOperatorTypeOR,
					Criterions: cns,
				})
			}
		}

		// One profile → the tag is the bare key (CVE / advisory ID), keeping the
		// common single-profile output stable. Multiple profiles within one key →
		// suffix each tag with a hash of the profile, so a tag moves only when its
		// profile's content does, which changes the Vulnerability record anyway.
		// A product-based suffix would move with every version range Fortinet
		// edits into a product_id. Distinct profiles may still hash alike, and two
		// sharing a tag would tie each one's condition to the other's record, so a
		// collision hard-errors rather than picking one.
		tags := make(map[profile]segmentTypes.DetectionTag, len(profiles))
		for p := range profiles {
			tag := segmentTypes.DetectionTag(key)
			if len(profiles) > 1 {
				tag = segmentTypes.DetectionTag(fmt.Sprintf("%s_%08x", key, p.hash()))
			}
			for q, t := range tags {
				if t == tag {
					return dataTypes.Data{}, errors.Errorf("profiles %+v and %+v hash to one tag %q (advisory %s, %s)", q, p, tag, id, key)
				}
			}
			tags[p] = tag
		}

		for p, g := range profiles {
			tag := tags[p]
			sevs, err := p.severities()
			if err != nil {
				return dataTypes.Data{}, errors.Wrapf(err, "severity for advisory %s, %s", id, key)
			}

			seg := segmentTypes.Segment{Ecosystem: ecosystemTypes.EcosystemTypeCPE, Tag: tag}

			// Every profile comes from a listed product, so each has criterions
			// and its segment a matching condition.
			segments = append(segments, seg)
			conditions = append(conditions, conditionTypes.Condition{
				Criteria: criteriaTypes.Criteria{
					Operator:   criteriaTypes.CriteriaOperatorTypeOR,
					Criterias:  g.criterias,
					Criterions: g.criterions,
				},
				Tag: tag,
			})

			// A no-CVE key (the advisory ID) emits only the advisory segment and
			// detection condition above — no Vulnerability record. The consumer
			// synthesizes a VulnInfo from the advisory ID via its advisory
			// fallback, which fires only when no Vulnerability shares the tag.
			if key == id {
				continue
			}

			vulns = append(vulns, vulnerabilityTypes.Vulnerability{
				Content: vulnerabilityContentTypes.Content{
					ID: vulnerabilityContentTypes.VulnerabilityID(key),
					// Per-object v.Title is product-family specific boilerplate
					// ("FortiOS - HIGH - FG-IR-..."); use the advisory's document
					// title, which is descriptive and stable across the merge.
					Title:       fetched.Document.Title,
					Description: a.description,
					Severity:    sevs,
					CWE: func() []cweTypes.CWE {
						cwes := slices.Compact(slices.Sorted(slices.Values(a.cwe)))
						if len(cwes) == 0 {
							return nil
						}
						return []cweTypes.CWE{{Source: "fortiguard.fortinet.com", CWE: cwes}}
					}(),
					Mitigations: p.mitigations(),
					Workarounds: func() []remediationTypes.Remediation {
						var rs []remediationTypes.Remediation
						for _, w := range slices.Compact(slices.Sorted(slices.Values(a.workarounds))) {
							rs = append(rs, remediationTypes.Remediation{Source: "fortiguard.fortinet.com", Description: w})
						}
						return rs
					}(),
					References: func() []referenceTypes.Reference {
						var rs []referenceTypes.Reference
						for _, u := range slices.Compact(slices.Sorted(slices.Values(a.references))) {
							rs = append(rs, referenceTypes.Reference{Source: "fortiguard.fortinet.com", URL: u})
						}
						return rs
					}(),
				},
				Segments: []segmentTypes.Segment{seg},
			})
		}
	}

	return dataTypes.Data{
		ID: dataTypes.RootID(id),
		Advisories: []advisoryTypes.Advisory{{
			Content: advisoryContentTypes.Content{
				ID:    advisoryContentTypes.AdvisoryID(id),
				Title: fetched.Document.Title,
				// A no-CVE advisory carries its summary here (keyed by the advisory
				// ID), since the consumer's advisory fallback reads the advisory
				// Description; CVE advisories keep descriptions on their per-CVE
				// vulnerability records instead.
				Description: func() string {
					if a, ok := accs[id]; ok {
						return a.description
					}
					return ""
				}(),
				References: []referenceTypes.Reference{{
					Source: "fortiguard.fortinet.com",
					URL:    fmt.Sprintf("https://fortiguard.fortinet.com/psirt/%s", id),
				}},
				Published: utiltime.Parse([]string{"2006-01-02T15:04:05", time.RFC3339}, fetched.Document.Tracking.InitialReleaseDate),
				Modified:  utiltime.Parse([]string{"2006-01-02T15:04:05", time.RFC3339}, fetched.Document.Tracking.CurrentReleaseDate),
			},
			Segments: segments,
		}},
		Vulnerabilities: vulns,
		Detections: func() []detectionTypes.Detection {
			if len(conditions) == 0 {
				return nil
			}
			return []detectionTypes.Detection{{
				Ecosystem:  ecosystemTypes.EcosystemTypeCPE,
				Conditions: conditions,
			}}
		}(),
		DataSource: sourceTypes.Source{
			ID:   sourceTypes.FortinetCSAF,
			Raws: raws,
		},
	}, nil
}

// buildProductRefs maps every product_version / product_version_range product_id
// to its ancestor product name and version expression. Two product-tree dialects
// exist: all current advisories use the standard one (product nodes are category
// "product", version leaves are named "<product>/<expr>"), two of them, as revised
// in 2026-12, with product families in place of the product nodes (see
// readFamily); exactly one historical advisory (FG-IR-21-173) uses a legacy one
// (category "product_name", leaves "<product> <version>" with a space and no
// slash). Switch on the advisory ID so the exception is explicit and bounded, and
// have each dialect hard-error when its assumption is violated — so Fortinet
// standardizing FG-IR-21-173, or a new legacy-format advisory, surfaces loudly
// instead of being silently mis-parsed.
// The name → CPE whitelist is resolved later, for each listed product, at the
// use-site (toCriterions).
func buildProductRefs(id string, branches []csafTypes.Branch) (map[string]productRef, error) {
	switch id {
	case "FG-IR-21-173":
		return buildProductRefsLegacy(branches)
	default:
		return buildProductRefsStandard(branches)
	}
}

// buildProductRefsStandard maps a standard-dialect product tree: product nodes
// are category "product" and version leaves are named "<product>/<expr>". A
// product_name leaf is read with the product_family branch beside it (see
// readFamily). It hard-errors on a legacy-dialect node (a "product_name"
// branch), a version leaf without the "/" separator, or a product_id that
// names two versions.
func buildProductRefsStandard(branches []csafTypes.Branch) (map[string]productRef, error) {
	refMap := make(map[string]productRef)

	var walk func(bs []csafTypes.Branch, productName string) error
	walk = func(bs []csafTypes.Branch, productName string) error {
		for _, b := range bs {
			pn := productName
			switch b.Category {
			case "product_name":
				if !isFamilyLeaf(b) {
					return errors.Errorf("unexpected legacy product_name node %q in a standard-dialect advisory", b.Name)
				}
				if err := readFamily(b, bs, refMap); err != nil {
					return errors.Wrapf(err, "read product family %q", b.Name)
				}
			case "product_family":
				// A product_name leaf beside the family reads its members. Any
				// other family is a grouping under the product above it.
				if slices.ContainsFunc(bs, func(s csafTypes.Branch) bool { return isFamilyLeaf(s) && s.Name == b.Name }) {
					continue
				}
			case "product":
				pn = b.Name
			case "product_version", "product_version_range":
				if pn != "" && b.Product != nil && b.Product.ProductID != "" {
					_, after, ok := strings.Cut(b.Name, "/")
					if !ok {
						return errors.Errorf("standard-dialect version leaf %q has no %q separator", b.Name, "/")
					}
					if err := addProductRef(refMap, b.Product.ProductID, productRef{productName: pn, versionExp: strings.TrimSpace(after)}); err != nil {
						return errors.Wrapf(err, "version leaf %q", b.Name)
					}
				}
			default:
			}
			if err := walk(b.Branches, pn); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(branches, ""); err != nil {
		return nil, err
	}

	return refMap, nil
}

// addProductRef maps pid to ref. Fortinet repeats a leaf in some trees, so
// mapping pid to the same ref again is accepted; mapping it to another one
// errors, since either of them could be the one a list means.
func addProductRef(refMap map[string]productRef, pid csafTypes.ProductID, ref productRef) error {
	if existing, ok := refMap[string(pid)]; ok && existing != ref {
		return errors.Errorf("product_id %q names two versions: %q of %q and %q of %q", pid, existing.versionExp, existing.productName, ref.versionExp, ref.productName)
	}
	refMap[string(pid)] = ref
	return nil
}

// isFamilyLeaf reports whether b is a product_name leaf, which carries a
// product, unlike the product_name branches of the legacy dialect (see
// buildProductRefsLegacy).
func isFamilyLeaf(b csafTypes.Branch) bool {
	return b.Category == "product_name" && b.Product != nil && len(b.Branches) == 0
}

// familiesBeside returns the product_family branches among siblings that have
// the name of the product_name leaf. readFamily admits exactly one.
func familiesBeside(leaf csafTypes.Branch, siblings []csafTypes.Branch) []csafTypes.Branch {
	var families []csafTypes.Branch
	for _, b := range siblings {
		if b.Category == "product_family" && b.Name == leaf.Name {
			families = append(families, b)
		}
	}
	return families
}

// readFamily maps the version leaves of the product_family branch that sits
// beside the product_name leaf among siblings, under its name. Fortinet revised
// FG-IR-26-280 and FG-IR-26-296 in 2026-12 to define their products so, instead
// of under a "product" branch:
//
//	{"category": "product_name", "name": "FortiWeb", "product": {"name": "FortiWeb", "product_id": "FortiWeb"}},
//	{"category": "product_family", "name": "FortiWeb", "branches": [
//		{"category": "product_version", "name": "FortiWeb/7.2.12", "product": {"name": "FortiWeb", "product_id": "FortiWeb 7.2.12"}},
//		{"category": "product_version", "name": "FortiWeb 7.2.13", "product": {"name": "FortiWeb 7.2.13", "product_id": "FortiWeb-7.2.13"}}
//	]}
//
// A member is named "<product>/<expr>", as in the rest of the standard dialect,
// or is a fixed release, which the other advisories leave undefined (see
// defineNotAffected): "<product> <X>", with product_id "<product>-<X>". The
// product_name leaf has no version; its product_id is what the references scope
// by (see indexCoverage).
//
// Anything else hard-errors: a product_name leaf whose product is not its name,
// or that has not exactly one family of its name beside it, and a member of any
// other shape.
func readFamily(leaf csafTypes.Branch, siblings []csafTypes.Branch, refMap map[string]productRef) error {
	if leaf.Product.Name != leaf.Name || string(leaf.Product.ProductID) != leaf.Name {
		return errors.Errorf("unexpected product of product_name leaf. expected: name and product_id %q, actual: name %q, product_id %q", leaf.Name, leaf.Product.Name, leaf.Product.ProductID)
	}

	families := familiesBeside(leaf, siblings)
	if len(families) != 1 {
		return errors.Errorf("unexpected number of product_family branches beside the product_name leaf. expected: 1, actual: %d", len(families))
	}

	for _, b := range families[0].Branches {
		exp, err := familyMemberExp(b, leaf.Name)
		if err != nil {
			return errors.Wrapf(err, "member %q", b.Name)
		}
		if err := addProductRef(refMap, b.Product.ProductID, productRef{productName: leaf.Name, versionExp: exp}); err != nil {
			return errors.Wrapf(err, "member %q", b.Name)
		}
	}
	return nil
}

// familyMemberExp returns the version expression of a member of the product
// family productName (see readFamily).
func familyMemberExp(b csafTypes.Branch, productName string) (string, error) {
	switch b.Category {
	case "product_version", "product_version_range":
	default:
		return "", errors.Errorf("unexpected category. expected: %q, actual: %q", []string{"product_version", "product_version_range"}, b.Category)
	}
	if b.Product == nil || b.Product.ProductID == "" || len(b.Branches) > 0 {
		return "", errors.New("unexpected branch. expected: a leaf with a product")
	}

	if after, ok := strings.CutPrefix(b.Name, fmt.Sprintf("%s/", productName)); ok {
		exp := strings.TrimSpace(after)
		// An empty expression would read as every version of the product.
		if exp == "" {
			return "", errors.New("unexpected empty version expression")
		}
		if b.Product.Name != productName {
			return "", errors.Errorf("unexpected product name. expected: %q, actual: %q", productName, b.Product.Name)
		}
		return exp, nil
	}

	rest, named := strings.CutPrefix(b.Name, fmt.Sprintf("%s ", productName))
	version, ok := fixedRelease(b.Product.ProductID, productName)
	if !named || !ok || b.Category != "product_version" || b.Product.Name != b.Name || string(b.Product.ProductID) != fmt.Sprintf("%s-%s", productName, rest) {
		return "", errors.Errorf("unexpected version leaf. expected: %q, or a product_version %q with product_id %q naming a fixed release, actual: category %q, product name %q, product_id %q", fmt.Sprintf("%s/<expr>", productName), fmt.Sprintf("%s <X>", productName), fmt.Sprintf("%s-<X>", productName), b.Category, b.Product.Name, b.Product.ProductID)
	}
	return version, nil
}

// buildProductRefsLegacy maps the legacy-dialect product tree of the one advisory
// that uses it (FG-IR-21-173): product nodes are category "product_name" and
// version leaves are named "<product> <version>" (a space, no slash). It
// hard-errors on a standard-dialect node (category "product"), a slash-containing
// leaf, or a leaf not prefixed by its product name.
func buildProductRefsLegacy(branches []csafTypes.Branch) (map[string]productRef, error) {
	refMap := make(map[string]productRef)

	var walk func(bs []csafTypes.Branch, productName string) error
	walk = func(bs []csafTypes.Branch, productName string) error {
		for _, b := range bs {
			pn := productName
			switch b.Category {
			case "product":
				return errors.Errorf("unexpected standard product node %q in the legacy-dialect advisory", b.Name)
			case "product_name":
				pn = b.Name
			case "product_version", "product_version_range":
				if pn != "" && b.Product != nil && b.Product.ProductID != "" {
					if strings.Contains(b.Name, "/") {
						return errors.Errorf("legacy-dialect version leaf %q unexpectedly contains %q", b.Name, "/")
					}
					exp, ok := strings.CutPrefix(b.Name, pn)
					if !ok {
						return errors.Errorf("legacy-dialect version leaf %q is not prefixed by product name %q", b.Name, pn)
					}
					refMap[string(b.Product.ProductID)] = productRef{productName: pn, versionExp: strings.TrimSpace(exp)}
				}
			default:
			}
			if err := walk(b.Branches, pn); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(branches, ""); err != nil {
		return nil, err
	}

	return refMap, nil
}

// unconvertibleProductError marks a present product name or version the
// extractor cannot compare: a name missing from the whitelist, or a version
// expression it cannot read or compare (a non-numeric train, a range clause
// without a known operator or with a non-numeric bound, wherever it sits, or
// a concrete version its comparator does not parse). A known_affected row
// keeps the product and expression in an unconverted criterion
// (product.UnconvertedCriterion), with a warning; a known_not_affected row
// fails. An expression whose every clause reads but that contradicts itself
// (an empty clause or bound, two bounds of a side, an inverted or empty
// range) fails either way, as does every other error.
type unconvertibleProductError struct{ error }

func (e *unconvertibleProductError) Unwrap() error { return e.error }

// toCriterions resolves a product ID to its CPE criteria. Structural errors
// include missing product references, contradictory ranges, and invalid CPE
// definitions.
func toCriterions(productID string, refMap map[string]productRef) ([]criterionTypes.Criterion, error) {
	ref, ok := refMap[productID]
	if !ok || strings.TrimSpace(ref.productName) == "" {
		return nil, errors.Errorf("cannot resolve %q to a named product_version in the tree", productID)
	}

	cpes, rt, knownProduct := product.Resolve(ref.productName)
	r, bakeVersion, err := resolveVersion(ref.productName, rt, ref.versionExp)
	if err != nil {
		return nil, errors.Wrapf(err, "resolve version for %q", productID)
	}
	// Check numeric bounds and satisfiability before falling back for a product
	// name we do not recognize. Contradictory numeric bounds are invalid for
	// every product.
	if r != nil {
		for _, b := range []string{r.GreaterEqual, r.GreaterThan, r.LessEqual, r.LessThan} {
			if b == "" {
				continue
			}
			// Every bound is numeric across the whole corpus. A non-numeric
			// bound (a version like "25.2.a", which only ever appears as an
			// enumerated concrete version, never as a bound) signals an upstream
			// format change or a parsing bug, so the row is unconvertible.
			if _, err := numericVersion.NewVersion(b); err != nil {
				return nil, &unconvertibleProductError{errors.Wrapf(err, "unexpected non-numeric range bound %q for %q (expr %q)", b, productID, ref.versionExp)}
			}
		}
		// Milestone releases need train-granular bounds (e.g. "25.2"). A
		// longer numeric bound can put a number across from a milestone letter,
		// which the comparator cannot order, so the row is unconvertible: this
		// is checked before the order of the bounds below, which would compare
		// such a bound all the same (">=25.3|<=25.2.1").
		if knownProduct && product.NonNumericVersioned(rt) {
			for _, b := range []string{r.GreaterEqual, r.GreaterThan, r.LessEqual, r.LessThan} {
				if strings.Count(b, ".") >= 2 {
					return nil, &unconvertibleProductError{errors.Errorf("product %q is non-numeric-versioned and must use a train range (bound dot<=1), got bound %q (expr %q)", productID, b, ref.versionExp)}
				}
			}
		}
		// Reject a range no version can satisfy: extraction would succeed
		// and the detector never match, a silent false negative. Unlike an
		// expression this extractor cannot read, which an affected row keeps
		// unconverted with a warning, such a range reads as a comparable one,
		// so nothing would report it. Two shapes: a lower bound above the
		// upper one (">=7.2.7|<=7.2.0"), and equal bounds with an exclusive
		// side (">7.2.0|<7.2.0", ">7.2.0|<=7.2.0"), since Range.Accept rejects
		// the bound value itself for gt/lt. Equal inclusive bounds
		// (">=7.2.0|<=7.2.0") are a one-version range and stay allowed. The
		// CVRF supplement rejects the same shapes.
		//
		// resolveVersion sets at most one bound per side, so reading one field
		// of each side is the whole range.
		if lo, hi := cmp.Or(r.GreaterEqual, r.GreaterThan), cmp.Or(r.LessEqual, r.LessThan); lo != "" && hi != "" {
			vlo, err := numericVersion.NewVersion(lo)
			if err != nil {
				return nil, errors.Wrapf(err, "parse lower bound %q for %q (expr %q)", lo, productID, ref.versionExp)
			}
			vhi, err := numericVersion.NewVersion(hi)
			if err != nil {
				return nil, errors.Wrapf(err, "parse upper bound %q for %q (expr %q)", hi, productID, ref.versionExp)
			}
			c, err := vlo.Compare(vhi)
			if err != nil {
				return nil, errors.Wrapf(err, "compare bounds %q, %q for %q (expr %q)", lo, hi, productID, ref.versionExp)
			}
			switch {
			case c > 0:
				return nil, errors.Errorf("inverted range for %q: lower bound %q > upper bound %q (expr %q)", productID, lo, hi, ref.versionExp)
			case c == 0 && (r.GreaterThan != "" || r.LessThan != ""):
				return nil, errors.Errorf("empty range for %q: bounds %q and %q are equal but not both inclusive (expr %q)", productID, lo, hi, ref.versionExp)
			}
		}
		r.Type = rt
	}
	if !knownProduct {
		return nil, &unconvertibleProductError{errors.Errorf("unknown fortinet product %q (%q; add it to internal/product)", ref.productName, productID)}
	}
	if bakeVersion != "" {
		// Validate the concrete version before baking. BakeVersion accepts many
		// CPE-legal-but-bogus shapes ("7.0.x", "v7.0.0", "7..0"),
		// which would bake a version no scanner reports — a silent detection
		// false-negative. Defer "is this a real version" to the same parser the
		// detector uses (product.ValidateVersion): a numeric product must parse
		// under the numeric scheme, a non-numeric-versioned product (FortiSASE,
		// FortiSASE-Sovereign) under the milestone scheme (which also accepts a
		// single letter component, "25.2.a"). resolveVersion has already
		// respelled the misspellings Fortinet is known to give such a product's
		// releases (product.NormalizeVersion), so any other is unconvertible
		// here.
		if err := product.ValidateVersion(rt, bakeVersion); err != nil {
			return nil, &unconvertibleProductError{errors.Wrapf(err, "unexpected concrete version %q for %q (expr %q)", bakeVersion, productID, ref.versionExp)}
		}
		for i, cpe := range cpes {
			baked, err := product.BakeVersion(cpe, bakeVersion)
			if err != nil {
				return nil, errors.Wrapf(err, "bake version for %q", productID)
			}
			cpes[i] = baked
		}
	}

	cns := make([]criterionTypes.Criterion, 0, len(cpes))
	for _, cpe := range cpes {
		cns = append(cns, criterionTypes.Criterion{
			Type: criterionTypes.CriterionTypeCPE,
			CPE: &ccTypes.Criterion{
				Vulnerable: true,
				FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
				CPE:        ccTypes.CPE(cpe),
				// Each criterion gets its own copy, so no two share a Range.
				Range: func() *ccRangeTypes.Range {
					if r == nil {
						return nil
					}
					c := *r
					return &c
				}(),
			},
		})
	}
	return cns, nil
}

// milestoneTrainPattern is a milestone of a non-numeric-versioned product
// named as a train ("25.1.a" of "25.1.a all versions"): a numeric X.Y, which
// it captures, and one milestone letter.
var milestoneTrainPattern = regexp.MustCompile(`^(\d+\.\d+)\.[a-z]$`)

// wildcardTrainPattern is a train with a wildcard last component ("6.X" of
// "6.X all versions"): a numeric train, which it captures, and "X" or "x".
var wildcardTrainPattern = regexp.MustCompile(`^(\d+(?:\.\d+)*)\.[xX]$`)

// boundOperator returns the comparison operator that a range clause starts
// with, "" for none.
func boundOperator(part string) string {
	for _, op := range []string{">=", ">", "<=", "<"} {
		if strings.HasPrefix(part, op) {
			return op
		}
	}
	return ""
}

// resolveVersion interprets a CSAF Fortinet version expression for the named
// product and returns exactly one of three outcomes, so the caller never has
// to guess:
//   - (range, "",   nil): narrow the CPE by this version range
//   - (nil,   ver,  nil): bake this concrete version into the CPE
//   - (nil,   "",   nil): whole product — leave the CPE version wildcarded
//
// The product name decides the exact-vs-train split for a bare version token
// (product.IsExactVersion): "7.166" is a concrete IPS Engine build to bake,
// but "7.4" is a FortiOS train to range-over. A concrete version is returned
// as Fortinet's release notes spell it (product.NormalizeVersion): FortiSASE
// "26.3.1_a" as 26.3.1.a. The whole-product outcome covers an empty/"all
// versions" expression. A non-numeric "<x> all versions" (e.g. a product
// name leaked into the version, "FortiClient iOS all versions") is not
// silently widened to whole product — it is unconvertible (see
// unconvertibleProductError), since it never legitimately appears in a listed
// product's version. The non-numeric
// prefixes read are a numeric train with a wildcard last component, "6.X all
// versions", which reads as that train, and a milestone of a
// non-numeric-versioned product (rt, see product.NonNumericVersioned),
// "25.1.a all versions", which reads as its X.Y train.
func resolveVersion(productName string, rt ccRangeTypes.RangeType, exp string) (*ccRangeTypes.Range, string, error) {
	switch {
	case exp == "" || exp == "all versions":
		return nil, "", nil
	case strings.HasSuffix(exp, "all versions"):
		// "<train> all versions" → the whole X.Y train (e.g. "7.0 all versions").
		// The prefix must be a numeric train. Anything else — an empty prefix, or
		// a product name leaked into the version like "FortiClient iOS all
		// versions" — is unexpected in a listed product's version, so it is
		// unconvertible rather than silently widened to the whole product (which
		// would mask the leak).
		train := strings.TrimSpace(strings.TrimSuffix(exp, "all versions"))
		// Except a numeric train with a wildcard last component: FG-IR-26-180
		// lists FortiSIEM "6.X all versions" as not affected, its vendor_fix
		// reading "FortiSIEM 6.X: Not Applicable" beside the 7.x trains, so
		// every 6.x release. It reads as the train the wildcard spans, 6. A
		// wildcard after a concrete release ("7.0.1.X all versions") is still
		// unconvertible, in TrainRange.
		if m := wildcardTrainPattern.FindStringSubmatch(train); m != nil {
			train = m[1]
		}
		// Except a milestone of a non-numeric-versioned product: FG-IR-26-268,
		// 269 and 270 list FortiSASE "25.1.a all versions". Its bounds must stay
		// train-granular (see toCriterions), so it reads as the X.Y train it
		// sits in, 25.1. That over-covers the train's bare release and its other
		// milestones (25.1, 25.1.b, 25.1.c), which "25.1.a all versions" does
		// not name; each of those advisories lists "25.1 all versions" as well,
		// so their detection is unchanged. Only a numeric X.Y and one milestone
		// letter reads so: "25.1.a.2 all versions" or a numeric-versioned
		// product's "7.4.a all versions" is still unconvertible below.
		if m := milestoneTrainPattern.FindStringSubmatch(train); m != nil && product.NonNumericVersioned(rt) {
			train = m[1]
		}
		if _, err := numericVersion.NewVersion(train); err != nil {
			return nil, "", &unconvertibleProductError{errors.Wrapf(err, "unexpected non-numeric train %q in %q", train, exp)}
		}
		r, err := product.TrainRange(productName, train)
		if err != nil {
			return nil, "", &unconvertibleProductError{errors.Wrap(err, "train range")}
		}
		return &r, "", nil
	case strings.HasSuffix(" "+exp, " and above"):
		// Open-ended lower bound, e.g. "7.0.6 and above" → ge 7.0.6. The tree
		// builders trim the expression, so one without a version reads "and
		// above".
		ge := strings.TrimSpace(strings.TrimSuffix(" "+exp, " and above"))
		if ge == "" {
			// No version before "and above" → an empty bound would be treated as
			// "no constraint" and widen to the whole product, so reject it.
			return nil, "", errors.Errorf("empty lower bound in %q", exp)
		}
		// Type is set by the caller (toCriterions), which knows the product.
		return &ccRangeTypes.Range{GreaterEqual: ge}, "", nil
	case strings.ContainsAny(exp, "<>|") || strings.Contains(" "+exp+" ", " and "):
		// An expression with a "|", or an "and" between spaces, is a range
		// even with no operator, so a lone "|" or "and" is empty clauses, which
		// fail below, as ">=7.0.0|" does. "and" separates bounds below by the
		// same rule: Fortinet spaces its words with plain spaces, and an "and"
		// beside other whitespace separates nothing, here or there.
		r := ccRangeTypes.Range{}
		// At most one bound per side. A repeated side (">7.2.7|>=7.2.0|<=7.2.5",
		// ">=7.0.0|>=7.2.0") would either set both fields of that side, and the
		// order check in toCriterions reads only one of them, or overwrite the
		// first value with the second; either way the emitted range is not the
		// one written, so reject it rather than pick a bound.
		seen := make(map[string]bool, 2)
		// Fortinet joins the two bounds with "|" (">=7.0.0|<=7.0.5"), and in
		// FG-IR-26-205, 212 and 264 with " and " (">= 7.6.0 and <= 7.6.6"), so
		// both separate bounds alike and every check below holds for either.
		// " and " separates only here, between bounds: "7.0.6 and above" took
		// the case above.
		// The expression is padded with a space at each end first, so an
		// "and" at either end (">=7.6.0 and", as the tree builders trim it)
		// leaves an empty clause, as a "|" there does. Each " and " becomes
		// " | ", keeping the spaces that the next "and" of "and and" needs to
		// separate too, until none is left: that "and and" leaves an empty
		// clause, as "||" does.
		separated := " " + exp + " "
		for strings.Contains(separated, " and ") {
			separated = strings.ReplaceAll(separated, " and ", " | ")
		}
		parts := strings.Split(separated, "|")
		// A clause this parser does not read makes the expression
		// unconvertible wherever it sits, whatever else the expression holds:
		// one without a known operator (">=7.0.0|!=7.0.3", ">=7.0.0|7.0.5"),
		// or with a bound that is not numeric (">=7.0.0|<=7.0.a"). The checks
		// below then judge an expression whose every clause reads.
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			op := boundOperator(part)
			if op == "" {
				return nil, "", &unconvertibleProductError{errors.Errorf("unexpected bound %q in %q", part, exp)}
			}
			if v := strings.TrimSpace(strings.TrimPrefix(part, op)); v != "" {
				if _, err := numericVersion.NewVersion(v); err != nil {
					return nil, "", &unconvertibleProductError{errors.Wrapf(err, "unexpected non-numeric range bound %q in %q", v, exp)}
				}
			}
		}
		for _, part := range parts {
			part = strings.TrimSpace(part)
			var bound *string
			var op, side string
			switch {
			case strings.HasPrefix(part, ">="):
				op, bound, side = ">=", &r.GreaterEqual, "lower"
			case strings.HasPrefix(part, ">"):
				op, bound, side = ">", &r.GreaterThan, "lower"
			case strings.HasPrefix(part, "<="):
				op, bound, side = "<=", &r.LessEqual, "upper"
			case strings.HasPrefix(part, "<"):
				op, bound, side = "<", &r.LessThan, "upper"
			default:
				// Only an empty clause (">=7.2.0|") is left: a malformed
				// range, not a grammar to read.
				return nil, "", errors.Errorf("unexpected bound %q in %q", part, exp)
			}
			if seen[side] {
				return nil, "", errors.Errorf("more than one %s bound in %q", side, exp)
			}
			seen[side] = true
			// An empty version after the operator (e.g. ">" or ">=7.0.0|<=") would
			// be silently treated as "no constraint" by Range.Accept and over-match,
			// so reject it rather than emit an open-ended range.
			v := strings.TrimSpace(strings.TrimPrefix(part, op))
			if v == "" {
				return nil, "", errors.Errorf("empty bound %q in %q", part, exp)
			}
			*bound = v
		}
		return &r, "", nil
	case !product.IsExactVersion(productName, exp):
		// Bare train like "7.0" without the "all versions" suffix.
		r, err := product.TrainRange(productName, exp)
		if err != nil {
			return nil, "", &unconvertibleProductError{errors.Wrap(err, "train range")}
		}
		return &r, "", nil
	default:
		// Concrete version → bake into the CPE, spelled as the release notes
		// spell it.
		return nil, product.NormalizeVersion(rt, exp), nil
	}
}

// vulnProfile returns the profile of one CSAF vulnerability object for the
// product_id pid: the CVSS v3.1 vector of the score whose .products lists pid,
// the vendor impact whose .product_ids lists pid or which has none (and so
// covers the whole object), and the text of the "mitigation" remediation
// whose .product_ids lists pid. CSAF requires none of the three, so any may
// be missing, leaving that part of the profile empty; more than one distinct
// of any is a hard error (see below).
func vulnProfile(v csafTypes.Vulnerability, pid string) (profile, error) {
	// Fortinet emits at most one cvss vector and one impact per product. Hold a
	// single value and fail loudly on a second distinct one (a duplicate of the
	// same value is tolerated): picking one would mis-map a severity, and this
	// path only runs in CI, so a silent fallback would go unnoticed — a hard
	// error is the signal to revisit the grouping.
	var vector string
	for _, sc := range v.Scores {
		if !slices.Contains(sc.Products, csafTypes.ProductID(pid)) {
			continue
		}
		// A score may be missing, but one that lists the product carries its
		// vector: without it the severity would be dropped unnoticed.
		if sc.CvssV3 == nil || sc.CvssV3.VectorString == "" {
			return profile{}, errors.Errorf("score of %q listing %q has no cvss_v3 vector", v.CVE, pid)
		}
		if vector != "" && vector != sc.CvssV3.VectorString {
			return profile{}, errors.Errorf("vulnerability %q has multiple distinct cvss vectors (%q, %q)", v.CVE, vector, sc.CvssV3.VectorString)
		}
		vector = sc.CvssV3.VectorString
	}
	// Every cvss_v3 score in the corpus is CVSS:3.1 and parseable. A non-3.1
	// vector is unexpected upstream data, not a known shape we choose to skip —
	// hard-error rather than silently drop it (one that fails to parse errors
	// on emit, in profile.severities).
	if vector != "" && !strings.HasPrefix(vector, "CVSS:3.1/") {
		return profile{}, errors.Errorf("unexpected non-3.1 cvss vector %q", vector)
	}

	var impact string
	for _, t := range v.Threats {
		if t.Category != "impact" || (len(t.ProductIDs) > 0 && !slices.Contains(t.ProductIDs, csafTypes.ProductID(pid))) {
			continue
		}
		// Likewise an impact that covers the product carries its details
		// (CSAF requires them).
		if t.Details == "" {
			return profile{}, errors.Errorf("impact of %q covering %q has no details", v.CVE, pid)
		}
		if impact != "" && impact != t.Details {
			return profile{}, errors.Errorf("vulnerability %q has multiple distinct impacts (%q, %q)", v.CVE, impact, t.Details)
		}
		impact = t.Details
	}
	// Likewise at most one mitigation per product, held trimmed, since Fortinet
	// ends the text with a newline: the corpus has one (FG-IR-26-157, FortiWeb),
	// so a second distinct one is a shape to widen to deliberately rather than
	// pick from or merge. One that lists the product carries its details (CSAF
	// requires them on a remediation).
	var mitigation string
	for _, rem := range v.Remediations {
		if rem.Category != "mitigation" || !slices.Contains(rem.ProductIDs, csafTypes.ProductID(pid)) {
			continue
		}
		m := strings.TrimSpace(rem.Details)
		if m == "" {
			return profile{}, errors.Errorf("mitigation of %q listing %q has no details", v.CVE, pid)
		}
		if mitigation != "" && mitigation != m {
			return profile{}, errors.Errorf("vulnerability %q has multiple distinct mitigations for %q (%q, %q)", v.CVE, pid, mitigation, m)
		}
		mitigation = m
	}

	return profile{cvss: vector, impact: impact, mitigation: mitigation}, nil
}

func noteText(notes []csafTypes.Note, title string) string {
	for _, n := range notes {
		if n.Title == title {
			return strings.TrimSpace(n.Text)
		}
	}
	return ""
}

// placeholderNote reports whether a note's text is a Fortinet "no value here"
// placeholder rather than real content (the "Workarounds" note is literally
// "N/A" across the corpus), so it is dropped instead of emitted as a record.
func placeholderNote(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "n/a", "none":
		return true
	default:
		return false
	}
}
