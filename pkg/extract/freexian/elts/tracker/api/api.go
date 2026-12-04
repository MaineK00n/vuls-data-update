package api

import (
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/pkg/errors"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	detectionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	vcTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion"
	vcAffectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	vcAffectedRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	vcFixStatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	vcPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	vcSourcePackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/source"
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
	fetched "github.com/MaineK00n/vuls-data-update/pkg/fetch/freexian/elts/tracker/api"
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
		dir: filepath.Join(util.CacheDir(), "extract", "freexian", "elts", "tracker", "api"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Extract Freexian ELTS Tracker API")

	// The fetch writes one file per release and ID, <codename>/<yyyy|TEMP>/<ID>.json:
	// each ID's files are extracted together, every release an ecosystem of the
	// same data.
	files := make(map[string][]string)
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

		id := strings.TrimSuffix(filepath.Base(path), ".json")
		files[id] = append(files[id], path)

		return nil
	}); err != nil {
		return errors.Wrapf(err, "walk %s", args)
	}

	for id, paths := range files {
		extracted, err := extract(args, id, paths)
		if err != nil {
			return errors.Wrapf(err, "extract %s", id)
		}

		d := "TEMP"
		if strings.HasPrefix(id, "CVE-") {
			ss, err := util.Split(id, "-", "-")
			if err != nil {
				return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", id)
			}
			if _, err := time.Parse("2006", ss[1]); err != nil {
				return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", id)
			}
			d = ss[1]
		}

		p, err := utilfilepath.Join(options.dir, "data", d, fmt.Sprintf("%s.json", id))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, extracted, true); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
	}

	if err := util.Write(filepath.Join(options.dir, "datasource.json"), datasourceTypes.DataSource{
		ID:   sourceTypes.FreexianELTSTrackerAPI,
		Name: new("Freexian ELTS Tracker API"),
		Raw: func() []repositoryTypes.Repository {
			r, _ := utilgit.GetDataSourceRepository(args)
			if r == nil {
				return nil
			}
			return []repositoryTypes.Repository{*r}
		}(),
		Extracted: func() *repositoryTypes.Repository {
			if u, err := utilgit.GetOrigin(options.dir); err == nil {
				return &repositoryTypes.Repository{
					URL: u,
				}
			}
			return nil
		}(),
	}, false); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "datasource.json"))
	}

	return nil
}

// codenameToVersion is the one of the debian-security-tracker-salsa extractor
// (pkg/extract/debian/tracker/salsa): Freexian's tracker is the Debian security
// tracker extended to the releases under Extended LTS, and its data names the
// same Debian ecosystems.
var codenameToVersion = map[string]string{
	"buzz":         "1.1",
	"rex":          "1.2",
	"bo":           "1.3",
	"hamm":         "2.0",
	"slink":        "2.1",
	"potato":       "2.2",
	"woody":        "3.0",
	"sarge":        "3.1",
	"etch":         "4",
	"lenny":        "5",
	"squeeze":      "6",
	"wheezy":       "7",
	"jessie":       "8",
	"stretch":      "9",
	"buster":       "10",
	"bullseye":     "11",
	"bookworm":     "12",
	"trixie":       "13",
	"forky":        "14",
	"duke":         "15",
	"sid":          "sid",
	"experimental": "experimental",
}

func extract(root, id string, paths []string) (dataTypes.Data, error) {
	r := utiljson.NewJSONReader()

	var d dataTypes.Data
	for _, path := range paths {
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return dataTypes.Data{}, errors.Wrapf(err, "relative filepath. root: %q, path: %q", root, path)
		}
		code, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
		ver, ok := codenameToVersion[code]
		if !ok {
			return dataTypes.Data{}, errors.Errorf("unexpected release code name. expected: %q, actual: %q", slices.Sorted(maps.Keys(codenameToVersion)), code)
		}
		eco := ecosystemTypes.Ecosystem(fmt.Sprintf("%s:%s", ecosystemTypes.EcosystemTypeDebian, ver))

		var a fetched.Advisory
		if err := r.Read(path, root, &a); err != nil {
			return dataTypes.Data{}, errors.Wrapf(err, "read %s", path)
		}
		// The file's name gives where its data is written: it must be its ID.
		if a.ID != id {
			return dataTypes.Data{}, errors.Errorf("unexpected ID in %s. expected: %q, actual: %q", path, id, a.ID)
		}
		d.ID = dataTypes.RootID(a.ID)

		for _, p := range a.Packages {
			refs := []referenceTypes.Reference{{
				Source: "deb.freexian.com",
				URL:    fmt.Sprintf("https://deb.freexian.com/extended-lts/tracker/%s", a.ID),
			}}
			if p.DebianBug != nil {
				refs = append(refs, referenceTypes.Reference{
					Source: "deb.freexian.com",
					URL:    fmt.Sprintf("https://bugs.debian.org/cgi-bin/bugreport.cgi?bug=%d", *p.DebianBug),
				})
			}

			c, err := buildCondition(p)
			if err != nil {
				return dataTypes.Data{}, errors.Wrapf(err, "build condition for %q in %s", p.Name, code)
			}
			d.Detections = appendDetection(d.Detections, eco, c)

			sev, err := severity(p.Urgency)
			if err != nil {
				return dataTypes.Data{}, errors.Wrapf(err, "severity of %q in %s", p.Name, code)
			}
			content := vulnerabilityContentTypes.Content{
				ID:          vulnerabilityContentTypes.VulnerabilityID(a.ID),
				Description: a.Description,
				References:  refs,
			}
			if sev != nil {
				content.Severity = []severityTypes.Severity{{
					Type:   severityTypes.SeverityTypeVendor,
					Source: "deb.freexian.com",
					Vendor: sev,
				}}
			}
			d.Vulnerabilities = appendOrMergeVulnerability(d.Vulnerabilities, content, segmentTypes.Segment{
				Ecosystem: eco,
				Tag:       segmentTypes.DetectionTag(p.Name),
			})
		}
	}

	d.DataSource = sourceTypes.Source{
		ID:   sourceTypes.FreexianELTSTrackerAPI,
		Raws: r.Paths(),
	}

	return d, nil
}

// buildCondition reads the status the tracker gives a source package in a
// release: resolved in fixed_version, "0" when the release was never affected;
// open; or undetermined.
func buildCondition(p fetched.Package) (conditionTypes.Condition, error) {
	switch p.Status {
	case "resolved":
		switch p.FixedVersion {
		case "":
			return conditionTypes.Condition{}, errors.Errorf("unexpected fixed version. expected: %q, actual: %q", "<version>", p.FixedVersion)
		case "0":
			return newNotAffectedCondition(p.Name), nil
		default:
			return newFixedCondition(p.Name, p.FixedVersion), nil
		}
	case "open":
		vendor, err := unfixedVendor(p)
		if err != nil {
			return conditionTypes.Condition{}, errors.Wrap(err, "unfixed vendor")
		}
		return newUnfixedCondition(p.Name, vendor), nil
	case "undetermined":
		return newUnknownCondition(p.Name, "undetermined"), nil
	default:
		return conditionTypes.Condition{}, errors.Errorf("unexpected status. expected: %q, actual: %q", []string{"resolved", "open", "undetermined"}, p.Status)
	}
}

// unfixedVendor names an open issue as the salsa extractor names the same
// annotation: end-of-life for a package no longer supported in the release,
// ignored or postponed (nodsa_reason), no-dsa for a minor issue left to a point
// release, unfixed otherwise; followed by the nodsa note when there is one.
func unfixedVendor(p fetched.Package) (string, error) {
	switch p.NoDSAReason {
	case "", "ignored", "postponed":
	default:
		return "", errors.Errorf("unexpected nodsa reason. expected: %q, actual: %q", []string{"", "ignored", "postponed"}, p.NoDSAReason)
	}

	kind := "unfixed"
	switch {
	case p.Urgency == "end-of-life":
		kind = "end-of-life"
	case p.NoDSAReason != "":
		kind = p.NoDSAReason
	case p.NoDSA != "":
		kind = "no-dsa"
	}

	if p.NoDSA != "" {
		return fmt.Sprintf("%s: %s", kind, p.NoDSA), nil
	}
	return kind, nil
}

// severity returns the tracker's urgency as a vendor severity: the severity
// levels only (https://security-team.debian.org/security_tracker.html#severity-levels);
// "not yet assigned" and "end-of-life" give none.
func severity(urgency string) (*string, error) {
	switch urgency {
	case "unimportant", "low", "medium", "high":
		return &urgency, nil
	case "not yet assigned", "end-of-life":
		return nil, nil
	default:
		return nil, errors.Errorf("unexpected urgency. expected: %q, actual: %q", []string{"unimportant", "low", "medium", "high", "not yet assigned", "end-of-life"}, urgency)
	}
}

func newCondition(pkg string, vc vcTypes.Criterion) conditionTypes.Condition {
	return conditionTypes.Condition{
		Criteria: criteriaTypes.Criteria{
			Operator: criteriaTypes.CriteriaOperatorTypeOR,
			Criterions: []criterionTypes.Criterion{{
				Type:    criterionTypes.CriterionTypeVersion,
				Version: &vc,
			}},
		},
		Tag: segmentTypes.DetectionTag(pkg),
	}
}

func newFixedCondition(pkg, fixVersion string) conditionTypes.Condition {
	return newCondition(pkg, vcTypes.Criterion{
		Vulnerable: true,
		FixStatus:  &vcFixStatusTypes.FixStatus{Class: vcFixStatusTypes.ClassFixed},
		Package: vcPackageTypes.Package{
			Type:   vcPackageTypes.PackageTypeSource,
			Source: &vcSourcePackageTypes.Package{Name: pkg},
		},
		Affected: &vcAffectedTypes.Affected{
			Type:  vcAffectedRangeTypes.RangeTypeDPKG,
			Range: []vcAffectedRangeTypes.Range{{LessThan: fixVersion}},
			Fixed: []string{fixVersion},
		},
	})
}

func newUnfixedCondition(pkg, vendor string) conditionTypes.Condition {
	return newCondition(pkg, vcTypes.Criterion{
		Vulnerable: true,
		FixStatus: &vcFixStatusTypes.FixStatus{
			Class:  vcFixStatusTypes.ClassUnfixed,
			Vendor: vendor,
		},
		Package: vcPackageTypes.Package{
			Type:   vcPackageTypes.PackageTypeSource,
			Source: &vcSourcePackageTypes.Package{Name: pkg},
		},
	})
}

func newNotAffectedCondition(pkg string) conditionTypes.Condition {
	return newCondition(pkg, vcTypes.Criterion{
		Vulnerable: false,
		FixStatus: &vcFixStatusTypes.FixStatus{
			Class:  vcFixStatusTypes.ClassNotAffected,
			Vendor: "not-affected",
		},
		Package: vcPackageTypes.Package{
			Type:   vcPackageTypes.PackageTypeSource,
			Source: &vcSourcePackageTypes.Package{Name: pkg},
		},
	})
}

func newUnknownCondition(pkg, vendor string) conditionTypes.Condition {
	return newCondition(pkg, vcTypes.Criterion{
		Vulnerable: false,
		FixStatus: &vcFixStatusTypes.FixStatus{
			Class:  vcFixStatusTypes.ClassUnknown,
			Vendor: vendor,
		},
		Package: vcPackageTypes.Package{
			Type:   vcPackageTypes.PackageTypeSource,
			Source: &vcSourcePackageTypes.Package{Name: pkg},
		},
	})
}

func appendDetection(detections []detectionTypes.Detection, eco ecosystemTypes.Ecosystem, c conditionTypes.Condition) []detectionTypes.Detection {
	switch i := slices.IndexFunc(detections, func(e detectionTypes.Detection) bool { return e.Ecosystem == eco }); i {
	case -1:
		return append(detections, detectionTypes.Detection{
			Ecosystem:  eco,
			Conditions: []conditionTypes.Condition{c},
		})
	default:
		detections[i].Conditions = append(detections[i].Conditions, c)
		return detections
	}
}

func appendOrMergeVulnerability(vulns []vulnerabilityTypes.Vulnerability, content vulnerabilityContentTypes.Content, seg segmentTypes.Segment) []vulnerabilityTypes.Vulnerability {
	switch i := slices.IndexFunc(vulns, func(e vulnerabilityTypes.Vulnerability) bool {
		return vulnerabilityContentTypes.Compare(e.Content, content) == 0
	}); i {
	case -1:
		return append(vulns, vulnerabilityTypes.Vulnerability{
			Content:  content,
			Segments: []segmentTypes.Segment{seg},
		})
	default:
		vulns[i].Segments = append(vulns[i].Segments, seg)
		return vulns
	}
}
