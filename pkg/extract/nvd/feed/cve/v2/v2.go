package v2

import (
	"context"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/hashicorp/go-version"
	"github.com/knqyf263/go-cpe/common"
	"github.com/knqyf263/go-cpe/naming"
	"github.com/pkg/errors"
	"golang.org/x/sync/errgroup"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	cweTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/cwe"
	detectionType "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	ccTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion"
	ccRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	exploitTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/exploit"
	referenceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/reference"
	remediationTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/remediation"
	severityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity"
	v2Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v2"
	v30Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v30"
	v31Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v31"
	v40Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v40"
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
	cpematchTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/feed/cpematch/v2"
	cveTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/nvd/feed/cve/v2"
)

// cveIDPattern guards the CVE ID before it is used to build the output
// path. data.ID flows from the (external) NVD feed JSON into
// filepath.Join below; an unvalidated ID such as "CVE-2024/../../x-1"
// would survive util.Split and traverse outside outputDir. Anchoring on
// the full CVE-YYYY-N+ shape keeps both the year directory and the
// filename inside the tree. Serial is \d{4,} (CVE serials can exceed 4
// digits).
var cveIDPattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

type options struct {
	dir         string
	concurrency int
}

// Option configures the extraction.
type Option interface {
	apply(*options)
}

type dirOption string

func (d dirOption) apply(opts *options) {
	opts.dir = string(d)
}

// WithDir sets the output directory.
func WithDir(dir string) Option {
	return dirOption(dir)
}

type concurrencyOption int

func (c concurrencyOption) apply(opts *options) {
	opts.concurrency = int(c)
}

// WithConcurrency sets the number of parallel workers.
func WithConcurrency(concurrency int) Option {
	return concurrencyOption(concurrency)
}

type extractor struct {
	cpematchDir   string
	cpematchIndex map[string]string // matchCriteriaId → cpematch file path
	outputDir     string
	r             *utiljson.JSONReader
}

// Extract processes NVD Feed v2 CVE data, expanding cpematch entries
// and producing extracted detection data.
func Extract(cveDir, cpematchDir string, opts ...Option) error {
	options := &options{
		dir:         filepath.Join(util.CacheDir(), "extract", "nvd", "feed", "cve", "v2"),
		concurrency: runtime.NumCPU(),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Extract NVD Feed CVE v2")

	cveRoot, err := util.RawDir(cveDir)
	if err != nil {
		return errors.Wrapf(err, "find raw dir of %s", cveDir)
	}
	cpematchRoot, err := util.RawDir(cpematchDir)
	if err != nil {
		return errors.Wrapf(err, "find raw dir of %s", cpematchDir)
	}

	cpematchIndex, err := buildCpematchIndex(cpematchRoot)
	if err != nil {
		return errors.Wrap(err, "build cpematch index")
	}

	g, ctx := errgroup.WithContext(context.Background())
	// +1 for the producer goroutine below: counting it inside the
	// limited group with limit==concurrency==1 would deadlock (producer
	// occupies the only slot; no worker can start to drain reqChan).
	// Matches the pattern in extract/microsoft/msuc and extract/debian/tracker/salsa.
	g.SetLimit(1 + options.concurrency)

	reqChan := make(chan string)
	g.Go(func() error {
		defer close(reqChan)
		if err := filepath.WalkDir(cveRoot, func(path string, d fs.DirEntry, err error) error {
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

			select {
			case reqChan <- path:
			case <-ctx.Done():
				return ctx.Err()
			}
			return nil
		}); err != nil {
			return errors.Wrapf(err, "walk %s", cveRoot)
		}
		return nil
	})

	for i := 0; i < options.concurrency; i++ {
		g.Go(func() error {
			for path := range reqChan {
				if err := extract(path, cveDir, cpematchDir, cpematchIndex, options.dir); err != nil {
					return errors.Wrapf(err, "extract %s", path)
				}
			}
			return nil
		})
	}

	if err := g.Wait(); err != nil {
		return errors.Wrapf(err, "wait for extraction")
	}

	if err := util.Write(filepath.Join(options.dir, "datasource.json"), datasourceTypes.DataSource{
		ID:   sourceTypes.NVDFeedCVEv2,
		Name: new("NVD Feed CVE v2"),
		Raw: func() []repositoryTypes.Repository {
			var res []repositoryTypes.Repository
			cveGit, _ := utilgit.GetDataSourceRepository(cveDir)
			if cveGit != nil {
				res = append(res, *cveGit)
			}
			cpematchGit, _ := utilgit.GetDataSourceRepository(cpematchDir)
			if cpematchGit != nil {
				res = append(res, *cpematchGit)
			}
			return res
		}(),
		Extracted: utilgit.GetExtractedRepository(options.dir),
	}, false); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "datasource.json"))
	}

	return nil
}

func extract(cvePath, cveDir, cpematchDir string, cpematchIndex map[string]string, outputDir string) error {
	e := extractor{
		cpematchDir:   cpematchDir,
		cpematchIndex: cpematchIndex,
		outputDir:     outputDir,
		r:             utiljson.NewJSONReader(),
	}

	var fetched cveTypes.CVE
	if err := e.r.Read(cvePath, cveDir, &fetched); err != nil {
		return errors.Wrapf(err, "read json %s", cvePath)
	}

	data, err := e.buildData(fetched)
	if err != nil {
		return errors.Wrapf(err, "buildData %s", cvePath)
	}

	if !cveIDPattern.MatchString(string(data.ID)) {
		return errors.Errorf("unexpected ID format. expected: %q, actual: %q", "CVE-\\d{4}-\\d{4,}", data.ID)
	}

	splitted, err := util.Split(string(data.ID), "-", "-")
	if err != nil {
		return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d+", data.ID)
	}

	p, err := utilfilepath.Join(e.outputDir, "data", splitted[1], fmt.Sprintf("%s.json", data.ID))
	if err != nil {
		return errors.Wrap(err, "join")
	}

	if err := util.Write(p, data, true); err != nil {
		return errors.Wrapf(err, "write %s", p)
	}
	return nil
}

func (e extractor) buildData(fetched cveTypes.CVE) (dataTypes.Data, error) {
	ds, err := func() ([]detectionType.Detection, error) {
		switch len(fetched.Configurations) {
		case 0:
			return nil, nil
		default:
			rootCriteria := criteriaTypes.Criteria{
				Operator:  criteriaTypes.CriteriaOperatorTypeOR,
				Criterias: make([]criteriaTypes.Criteria, 0, len(fetched.Configurations)),
			}
			for _, c := range fetched.Configurations {
				ca, err := e.configurationToCriteria(c)
				if err != nil {
					return nil, errors.Wrapf(err, "configuration to criteria. ID: %s", fetched.ID)
				}
				rootCriteria.Criterias = append(rootCriteria.Criterias, ca)
			}
			return []detectionType.Detection{{
				Ecosystem: ecosystemTypes.EcosystemTypeCPE,
				Conditions: []conditionTypes.Condition{{
					Criteria: rootCriteria,
				}},
			}}, nil
		}
	}()
	if err != nil {
		return dataTypes.Data{}, errors.Wrapf(err, "build detection. ID: %s", fetched.ID)
	}

	ss := make([]severityTypes.Severity, 0, len(fetched.Metrics.CVSSMetricV2)+len(fetched.Metrics.CVSSMetricV30)+len(fetched.Metrics.CVSSMetricV31)+len(fetched.Metrics.CVSSMetricV40))
	switch cap(ss) {
	case 0:
		ss = nil
	default:
		for _, c := range fetched.Metrics.CVSSMetricV2 {
			sv2, err := v2Types.Parse(c.CvssData.VectorString)
			if err != nil {
				return dataTypes.Data{}, errors.Wrapf(err, "cvss v2 parse. vector: %s", c.CvssData.VectorString)
			}
			ss = append(ss, severityTypes.Severity{
				Type:   severityTypes.SeverityTypeCVSSv2,
				Source: c.Source,
				CVSSv2: sv2,
			})
		}
		for _, c := range fetched.Metrics.CVSSMetricV30 {
			v30, err := v30Types.Parse(c.CVSSData.VectorString)
			if err != nil {
				return dataTypes.Data{}, errors.Wrapf(err, "cvss v30 parse. vector: %s", c.CVSSData.VectorString)
			}
			ss = append(ss, severityTypes.Severity{
				Type:    severityTypes.SeverityTypeCVSSv30,
				Source:  c.Source,
				CVSSv30: v30,
			})
		}
		for _, c := range fetched.Metrics.CVSSMetricV31 {
			v31, err := v31Types.Parse(c.CVSSData.VectorString)
			if err != nil {
				return dataTypes.Data{}, errors.Wrapf(err, "cvss v31 parse. vector: %s", c.CVSSData.VectorString)
			}
			ss = append(ss, severityTypes.Severity{
				Type:    severityTypes.SeverityTypeCVSSv31,
				Source:  c.Source,
				CVSSv31: v31,
			})
		}
		for _, c := range fetched.Metrics.CVSSMetricV40 {
			v40, err := v40Types.Parse(c.CVSSData.VectorString)
			if err != nil {
				return dataTypes.Data{}, errors.Wrapf(err, "cvss v40 parse. vector: %s", c.CVSSData.VectorString)
			}
			ss = append(ss, severityTypes.Severity{
				Type:    severityTypes.SeverityTypeCVSSv40,
				Source:  c.Source,
				CVSSv40: v40,
			})
		}
	}

	return dataTypes.Data{
		ID: dataTypes.RootID(fetched.ID),
		Vulnerabilities: []vulnerabilityTypes.Vulnerability{
			{
				Content: vulnerabilityContentTypes.Content{
					ID: vulnerabilityContentTypes.VulnerabilityID(fetched.ID),
					Description: func() string {
						for _, d := range fetched.Descriptions {
							if d.Lang == "en" {
								return d.Value
							}
						}
						return ""
					}(),
					Severity: ss,
					CWE: func() []cweTypes.CWE {
						if len(fetched.Weaknesses) == 0 {
							return nil
						}

						m := make(map[string][]string)
						for _, w := range fetched.Weaknesses {
							for _, d := range w.Description {
								m[w.Source] = append(m[w.Source], d.Value)
							}
						}
						cs := make([]cweTypes.CWE, 0, len(m))
						for s, vs := range m {
							cs = append(cs, cweTypes.CWE{Source: s, CWE: util.Unique(vs)})
						}
						return cs
					}(),
					// NVD tags each reference with a classification. Only two
					// of those tags carry detection-relevant signal —
					// "Exploit" and "Mitigation" — so lift those into the
					// existing Exploit / Mitigations slots and drop the rest
					// ("Vendor Advisory", "Patch", "Broken Link", …).
					Mitigations: func() []remediationTypes.Remediation {
						var ms []remediationTypes.Remediation
						for _, r := range fetched.References {
							if slices.Contains(r.Tags, "Mitigation") {
								ms = append(ms, remediationTypes.Remediation{
									Source:      "nvd.nist.gov",
									Description: r.URL,
								})
							}
						}
						return ms
					}(),
					Exploit: func() []exploitTypes.Exploit {
						var es []exploitTypes.Exploit
						for _, r := range fetched.References {
							if slices.Contains(r.Tags, "Exploit") {
								es = append(es, exploitTypes.Exploit{
									Source: "nvd.nist.gov",
									Link:   r.URL,
								})
							}
						}
						return es
					}(),
					References: func() []referenceTypes.Reference {
						refs := make([]referenceTypes.Reference, 0, 1+len(fetched.References))
						refs = append(refs, referenceTypes.Reference{
							Source: "nvd.nist.gov",
							URL:    fmt.Sprintf("https://nvd.nist.gov/vuln/detail/%s", fetched.ID),
						})
						for _, r := range fetched.References {
							refs = append(refs, referenceTypes.Reference{
								Source: r.Source,
								URL:    r.URL,
							})
						}
						return refs
					}(),
					Published: utiltime.Parse([]string{"2006-01-02T15:04:05.000"}, fetched.Published),
					Modified:  utiltime.Parse([]string{"2006-01-02T15:04:05.000"}, fetched.LastModified),
				},
				// A segment ties the vulnerability to a detection in the same
				// ecosystem; when the record produced no detections (no
				// configurations) a segment would dangle, so it is emitted
				// only alongside detections.
				Segments: func() []segmentTypes.Segment {
					if len(ds) == 0 {
						return nil
					}
					return []segmentTypes.Segment{{Ecosystem: ecosystemTypes.EcosystemTypeCPE}}
				}(),
			},
		},
		Detections: ds,
		DataSource: sourceTypes.Source{
			ID:   sourceTypes.NVDFeedCVEv2,
			Raws: e.r.Paths(),
		},
	}, nil
}

func (e extractor) configurationToCriteria(config cveTypes.Config) (criteriaTypes.Criteria, error) {
	if config.Negate {
		return criteriaTypes.Criteria{}, errors.Errorf("negate=true on configuration is not implemented")
	}

	ca := criteriaTypes.Criteria{}
	switch config.Operator {
	case "AND":
		ca.Operator = criteriaTypes.CriteriaOperatorTypeAND
	case "OR", "":
		ca.Operator = criteriaTypes.CriteriaOperatorTypeOR
	default:
		return criteriaTypes.Criteria{}, errors.Errorf("unexpected configuration operator. expected: %q, actual: %q", []string{"AND", "OR", ""}, config.Operator)
	}

	ca.Criterias = make([]criteriaTypes.Criteria, 0, len(config.Nodes))
	for _, n := range config.Nodes {
		child, err := e.nodeToCriteria(n)
		if err != nil {
			return criteriaTypes.Criteria{}, errors.Wrap(err, "nodeToCriteria")
		}
		ca.Criterias = append(ca.Criterias, child)
	}
	return ca, nil
}

func (e extractor) nodeToCriteria(n cveTypes.Node) (criteriaTypes.Criteria, error) {
	if n.Negate {
		return criteriaTypes.Criteria{}, errors.Errorf("negate=true on node is not implemented")
	}
	ca := criteriaTypes.Criteria{}
	switch n.Operator {
	case "AND":
		ca.Operator = criteriaTypes.CriteriaOperatorTypeAND
	case "OR":
		ca.Operator = criteriaTypes.CriteriaOperatorTypeOR
	default:
		return criteriaTypes.Criteria{}, errors.Errorf("unexpected node operator. expected: %q, actual: %q", []string{"AND", "OR"}, n.Operator)
	}

	ca.Criterias = make([]criteriaTypes.Criteria, 0, len(n.CPEMatch))
	for _, match := range n.CPEMatch {
		if _, err := naming.UnbindFS(match.Criteria); err != nil {
			return criteriaTypes.Criteria{}, errors.Wrapf(err, "invalid format. CPE: %s", match.Criteria)
		}

		// NVD occasionally publishes a range endpoint with stray surrounding
		// whitespace (e.g. versionEndIncluding " 5.10.35" in CVE-2021-46973),
		// which fails semver parsing and would demote the whole range to
		// RangeTypeUnknown — losing the detection. Trim it so the endpoint
		// classifies and is emitted as a clean SEMVER bound.
		match.VersionStartIncluding = strings.TrimSpace(match.VersionStartIncluding)
		match.VersionStartExcluding = strings.TrimSpace(match.VersionStartExcluding)
		match.VersionEndIncluding = strings.TrimSpace(match.VersionEndIncluding)
		match.VersionEndExcluding = strings.TrimSpace(match.VersionEndExcluding)

		// A range exists when any of the four endpoints is set. This single
		// check decides both whether to emit a Range and whether to expand
		// the cpematch feed; buildCPEMatches is only meaningful with a range.
		hasRange := match.VersionStartIncluding != "" || match.VersionStartExcluding != "" ||
			match.VersionEndIncluding != "" || match.VersionEndExcluding != ""

		var (
			rangeType  ccRangeTypes.RangeType
			cpeMatches []ccTypes.CPE
			packed     *ccTypes.CPEMatchesPacked
		)
		if hasRange {
			ms, covered, rt, err := e.buildCPEMatches(match)
			if err != nil {
				return criteriaTypes.Criteria{}, errors.Wrap(err, "build cpe matches")
			}
			cpeMatches, rangeType = ms, rt
			if len(covered) > 0 {
				packed, err = ccTypes.PackCPEMatches(ccTypes.CPE(match.Criteria), covered)
				if err != nil {
					return criteriaTypes.Criteria{}, errors.Wrapf(err, "pack cpe matches. match criteria: %s", match.Criteria)
				}
			}
		}

		cn := criterionTypes.Criterion{
			Type: criterionTypes.CriterionTypeCPE,
			CPE: &ccTypes.Criterion{
				Vulnerable: match.Vulnerable,
				FixStatus: func() *fixstatusTypes.FixStatus {
					if match.Vulnerable {
						return &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown}
					}
					return nil
				}(),
				CPE: ccTypes.CPE(match.Criteria),
				Range: func() *ccRangeTypes.Range {
					if !hasRange {
						return nil
					}
					return &ccRangeTypes.Range{
						Type:         rangeType,
						GreaterEqual: match.VersionStartIncluding,
						GreaterThan:  match.VersionStartExcluding,
						LessEqual:    match.VersionEndIncluding,
						LessThan:     match.VersionEndExcluding,
					}
				}(),
				CPEMatches:       cpeMatches,
				CPEMatchesPacked: packed,
			},
		}

		ca.Criterias = append(ca.Criterias, criteriaTypes.Criteria{
			Operator:   criteriaTypes.CriteriaOperatorTypeOR,
			Criterions: []criterionTypes.Criterion{cn},
		})
	}
	return ca, nil
}

// semverBounds is the pre-parsed form of a CPEMatch's four range
// endpoints. Caller parses once per match and reuses across every
// cpematch entry expanded from that match.
type semverBounds struct {
	ge *version.Version // versionStartIncluding (>=)
	gt *version.Version // versionStartExcluding (>)
	le *version.Version // versionEndIncluding   (<=)
	lt *version.Version // versionEndExcluding   (<)
}

// parseRange parses match's four range endpoints and classifies the range in
// a single pass. When every non-empty endpoint parses as semver it returns the
// bounds and RangeTypeSEMVER; if any fails, the range is RangeTypeUnknown and
// the returned bounds are unusable (the caller must consult bounds only for a
// SEMVER range). This single parse is the whole range classification.
func parseRange(match cveTypes.CPEMatch) (semverBounds, ccRangeTypes.RangeType) {
	parse := func(s string) (*version.Version, bool) {
		if s == "" {
			return nil, true
		}
		v, err := version.NewSemver(s)
		return v, err == nil
	}
	var (
		b  semverBounds
		ok bool
	)
	if b.ge, ok = parse(match.VersionStartIncluding); !ok {
		return semverBounds{}, ccRangeTypes.RangeTypeUnknown
	}
	if b.gt, ok = parse(match.VersionStartExcluding); !ok {
		return semverBounds{}, ccRangeTypes.RangeTypeUnknown
	}
	if b.le, ok = parse(match.VersionEndIncluding); !ok {
		return semverBounds{}, ccRangeTypes.RangeTypeUnknown
	}
	if b.lt, ok = parse(match.VersionEndExcluding); !ok {
		return semverBounds{}, ccRangeTypes.RangeTypeUnknown
	}
	return b, ccRangeTypes.RangeTypeSEMVER
}

// versionInBounds reports whether v satisfies the pre-parsed range.
func versionInBounds(v *version.Version, b semverBounds) bool {
	if b.ge != nil && v.LessThan(b.ge) {
		return false
	}
	if b.gt != nil && !v.GreaterThan(b.gt) {
		return false
	}
	if b.le != nil && v.GreaterThan(b.le) {
		return false
	}
	if b.lt != nil && !v.LessThan(b.lt) {
		return false
	}
	return true
}

// buildCpematchIndex walks the cpematch feed directory and maps each
// matchCriteriaId (the JSON file's basename) to its file path. The raw
// cpematch fetch layout stores files in FNV-hashed subdirectories keyed
// by vendor:product, but the CVE feed and the cpematch feed disagree on
// some product spellings (e.g. nx-os vs nx_os), so that hash is not
// reproducible from the CVE side. Indexing by matchCriteriaId sidesteps
// the problem entirely.
func buildCpematchIndex(cpematchDir string) (map[string]string, error) {
	index := make(map[string]string)
	if err := filepath.WalkDir(cpematchDir, func(path string, d fs.DirEntry, err error) error {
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
		index[strings.TrimSuffix(d.Name(), ".json")] = path
		return nil
	}); err != nil {
		return nil, errors.Wrapf(err, "walk %s", cpematchDir)
	}
	return index, nil
}

// cpeNamesFromCpematch loads the cpematch file for the given matchCriteriaId
// via the prebuilt index and returns its expanded CPE names.
func (e extractor) cpeNamesFromCpematch(matchCriteriaId string) ([]string, error) {
	path, ok := e.cpematchIndex[matchCriteriaId]
	if !ok {
		return nil, errors.Errorf("cpematch not found for matchCriteriaId=%s", matchCriteriaId)
	}

	var cpeMatch cpematchTypes.MatchCriteria
	if err := e.r.Read(path, e.cpematchDir, &cpeMatch); err != nil {
		return nil, errors.Wrapf(err, "read json %s", path)
	}

	ns := make([]string, 0, len(cpeMatch.Matches))
	for _, m := range cpeMatch.Matches {
		ns = append(ns, m.CPEName)
	}
	return ns, nil
}

// buildCPEMatches classifies the CPEMatch's version range and expands the
// cpematch feed entries that populate cpecriterion.Criterion.CPEMatches. It
// returns the range type (SEMVER/Unknown) the caller stamps on the
// criterion's Range, derived from a single parse of the four endpoints — the
// same version.NewSemver work the per-entry coverage check below reuses.
//
// Precondition: invoke only for a match that carries at least one range
// endpoint (nodeToCriteria gates this with hasRange); a no-range match needs
// neither expansion nor range classification.
//
// The criterion's Range still narrows by version on the parent CPE; the
// returned list supplements Range with the versions Range cannot cover:
//
//   - Unknown range: Range cannot be evaluated at detection time, so every
//     concrete cpematch entry is added.
//   - SEMVER range: Range already covers every semver-parseable version
//     inside it, so only the entries Range misses (non-semver, or the rare
//     semver version outside the range) are added to the CPEMatches list.
//     The covered entries are returned separately for the caller to pack
//     (cpecriterion.CPEMatchesPacked), so that a pattern query, which no
//     Range can evaluate, can still match them by name. Packing stores an
//     entry by its attributes after the product, so a covered entry that
//     does not share the criterion's part, vendor and product (a criterion
//     with a wildcard product enumerates concrete products) stays in the
//     CPEMatches list with its whole name, as before.
//
// Lookup failures happen when the CVE feed and the cpematch feed have not
// been snapshotted atomically: a freshly added matchCriteriaId can exist in
// the CVE snapshot while the cpematch snapshot is still slightly behind.
// Severity depends on the range type:
//
//   - SEMVER: returns no matches after a WARN. The Range still evaluates
//     against semver-parseable versions, so detection only loses the
//     non-semver versions the cpematch would have enumerated; emitting the
//     criterion with Range alone is acceptable.
//   - Unknown: returns a wrapped err. The Range cannot be evaluated at
//     detection time (compare errors are swallowed) and there is no
//     CPEMatches fallback, so this CVE+match would be silently
//     undetectable. Refuse to emit a broken criterion — caller fails the
//     extract and the operator refreshes the cpematch snapshot.
func (e extractor) buildCPEMatches(match cveTypes.CPEMatch) ([]ccTypes.CPE, []ccTypes.CPE, ccRangeTypes.RangeType, error) {
	// One parse of the four endpoints yields both the bounds the per-entry
	// coverage check reuses and the range type the caller stamps on the
	// criterion — the whole range classification, done once.
	bounds, rangeType := parseRange(match)

	ns, err := e.cpeNamesFromCpematch(match.MatchCriteriaID)
	if err != nil {
		if rangeType == ccRangeTypes.RangeTypeUnknown {
			return nil, nil, rangeType, errors.Wrapf(err, "cpe names from cpematch lookup failed for unknown range. matchCriteriaID: %s, criteria: %s", match.MatchCriteriaID, match.Criteria)
		}

		slog.Warn("cpematch lookup failed", "matchCriteriaID", match.MatchCriteriaID, "criteria", match.Criteria, "err", err)
		return nil, nil, rangeType, nil
	}

	cpeMatches := make([]ccTypes.CPE, 0, len(ns))
	var covered []ccTypes.CPE
	for _, n := range ns {
		wfn, err := naming.UnbindFS(n)
		if err != nil {
			// Surface invalid CPE entries rather than silently dropping
			// them — without this it is hard to explain a missing
			// CPEMatches entry downstream. Logged at WARN with the parent
			// matchCriteriaId so the upstream data issue can be located.
			slog.Warn("invalid CPE in cpematch expansion; skipping", "matchCriteriaID", match.MatchCriteriaID, "cpeName", n, "err", err)
			continue
		}
		// Skip cpematch entries whose version is ANY or NA — meta markers,
		// not concrete versions the parent range was meant to enumerate.
		//   - ANY (`*`): a source-side wildcard is a superset of every
		//     concrete version, so injecting it would match any scanned CPE
		//     sharing the vendor and product — a spurious vendor:product-only
		//     hit. (Not seen in current feed data, but kept as a guard.)
		//   - NA (`-`): NVD enumerates the product's NA name under many
		//     ranged criteria (about 68k of the ranged matchCriteria in the
		//     2026-10 cpematch feed). Kept as an entry it would make the
		//     criterion VersionUnconfirmed for every concrete scan outside
		//     the Range and every pattern scan the enumeration misses (NA
		//     against a version is VU in cpecriterion.Accept), so each such
		//     range would also report every other version of the product.
		//     Skipping it costs a scan reporting `-` only its Exact: the main
		//     CPE, narrowed by the Range, still makes it VU.
		// wfn.GetString returns the logical names "ANY"/"NA" for `*`/`-`, so
		// check the raw value BEFORE unescaping — unescapeWFN strips
		// backslashes blindly, turning a concrete escaped `\*` or `\-` into a
		// bare `*` or `-` indistinguishable from the wildcard markers.
		switch verRaw := wfn.GetString(common.AttributeVersion); verRaw {
		case "ANY", "NA":
			continue
		default:
			ver := unescapeWFN(verRaw)

			// SEMVER range: an entry whose version is semver-parseable and
			// falls inside the range is already covered by the Range; it goes
			// to the packed set instead of CPEMatches. Non-semver or
			// out-of-range entries need to appear in CPEMatches (the latter
			// accounts for a tiny fraction of cases — segment-count or
			// pre-release ordering quirks in NVD data).
			if rangeType == ccRangeTypes.RangeTypeSEMVER && ccTypes.Packable(ccTypes.CPE(match.Criteria), ccTypes.CPE(n)) {
				if sv, err := version.NewSemver(ver); err == nil && versionInBounds(sv, bounds) {
					covered = append(covered, ccTypes.CPE(n))
					continue
				}
			}
			cpeMatches = append(cpeMatches, ccTypes.CPE(n))
		}
	}
	return cpeMatches, covered, rangeType, nil
}

// unescapeWFN removes WFN backslash escaping from attribute values.
// e.g. "7\\.1\\.2" → "7.1.2"
func unescapeWFN(s string) string {
	return strings.ReplaceAll(s, "\\", "")
}
