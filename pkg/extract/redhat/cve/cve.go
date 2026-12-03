package cve

import (
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pkg/errors"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	cweTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/cwe"
	detectionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	vcTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	rangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	vcPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	vcSourcePackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/source"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	referenceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/reference"
	remediationTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/remediation"
	severityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity"
	cvssV2Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v2"
	cvssV30Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v30"
	cvssV31Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v31"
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
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/cve"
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
		dir: filepath.Join(util.CacheDir(), "extract", "redhat", "cve"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Extract RedHat CVE")

	br := utiljson.NewJSONReader()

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

		r := br.Copy()
		var fetched cve.CVE
		if err := r.Read(path, args, &fetched); err != nil {
			return errors.Wrapf(err, "read json %s", path)
		}

		extracted, err := extract(fetched, r.Paths())
		if err != nil {
			return errors.Wrapf(err, "extract %s", path)
		}

		splitted, err := util.Split(fetched.Name, "-", "-")
		if err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", fetched.Name)
		}

		p, err := utilfilepath.Join(options.dir, "data", splitted[1], fmt.Sprintf("%s.json", fetched.Name))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, extracted, true); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}

		return nil
	}); err != nil {
		return errors.Wrapf(err, "walk %s", args)
	}

	if err := util.Write(filepath.Join(options.dir, "datasource.json"), datasourceTypes.DataSource{
		ID:   sourceTypes.RedHatCVE,
		Name: new("RedHat Security Data API"),
		Raw: func() []repositoryTypes.Repository {
			r, _ := utilgit.GetDataSourceRepository(args)
			if r != nil {
				return []repositoryTypes.Repository{*r}
			}
			return nil
		}(),
		Extracted: func() *repositoryTypes.Repository {
			if u, err := utilgit.GetOrigin(options.dir); err == nil {
				return &repositoryTypes.Repository{URL: u}
			}
			return nil
		}(),
	}, false); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "datasource.json"))
	}

	return nil
}

// The Red Hat CVE API (Security Data API) provides two types of package information:
//
//  1. affected_release: Lists the fixed source RPM in NEVR format (e.g. "curl-0:8.6.0-3.el9")
//     alongside a CPE identifying the product (e.g. "cpe:/o:redhat:enterprise_linux:9").
//     The Detections are built from it (see buildDetections). ~6% of the RHEL entries use the
//     modular format (e.g. "redis:7-9050020250115104757.9"), which identifies a module
//     build, not its RPMs; the API does not list the packages within a module, so these
//     entries are recorded as unconverted criteria, which take no part in detection.
//
//  2. package_state: Lists package names with a fix_state (e.g. "Affected", "Will not fix").
//     These have no version constraints because the packages are unfixed, meaning all versions
//     are affected. It is not extracted.
//
// The CSAF, VEX and OVAL data sources keep the RHEL update streams (EUS, AUS, ...), the
// add-ons and the layered products apart from RHEL with repositories. This one cannot, so
// only the fixes of the mainline and ELS of each major take part in detection; those of
// the update streams are recorded as unconverted criteria, and the add-ons and layered
// products are left out (see rhelMajor).
func extract(fetched cve.CVE, raws []string) (dataTypes.Data, error) {
	ss, err := buildSeverities(fetched)
	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "build severities")
	}

	ds, err := buildDetections(fetched)
	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "build detections")
	}

	return dataTypes.Data{
		ID: dataTypes.RootID(fetched.Name),
		Vulnerabilities: []vulnerabilityTypes.Vulnerability{{
			Content: vulnerabilityContentTypes.Content{
				ID:          vulnerabilityContentTypes.VulnerabilityID(fetched.Name),
				Title:       fetched.Bugzilla.Description,
				Description: strings.Join(fetched.Details, "\n"),
				Severity:    ss,
				CWE:         buildCWE(fetched),
				Mitigations: buildMitigations(fetched),
				References:  buildReferences(fetched),
				Published:   utiltime.Parse([]string{"2006-01-02T15:04:05Z"}, fetched.PublicDate),
			},
			Segments: func() []segmentTypes.Segment {
				if len(ds) == 0 {
					return nil
				}
				segs := make([]segmentTypes.Segment, 0, len(ds))
				for _, d := range ds {
					segs = append(segs, segmentTypes.Segment{Ecosystem: d.Ecosystem})
				}
				return segs
			}(),
		}},
		Detections: ds,
		DataSource: sourceTypes.Source{
			ID:   sourceTypes.RedHatCVE,
			Raws: raws,
		},
	}, nil
}

// buildDetections builds a Detection per RHEL major from affected_release: one
// criterion per fixed source RPM, ORed together with the unconverted criteria
// of the same major, which accept nothing and so cannot change the result.
// Identical criteria get one: a package listed alike under both CPE parts
// (cpe:/o:redhat:enterprise_linux:9 and cpe:/a:redhat:enterprise_linux:9), or a
// module build listed alike for several update streams (rhel_aus:8.4,
// rhel_tus:8.4, rhel_e4s:8.4). The criterion for the fix of an update stream
// names the stream's CPE, so one listed alike for rhel_aus:8.4 and
// rhel_eus_long_life:8.4 gets a criterion per stream.
func buildDetections(fetched cve.CVE) ([]detectionTypes.Detection, error) {
	cm := make(map[string][]criterionTypes.Criterion)
	for _, r := range fetched.AffectedRelease {
		major, stream, err := rhelMajor(r.Cpe)
		if err != nil {
			return nil, errors.Wrapf(err, "detect major version of %q", r.Cpe)
		}
		if major == "" || r.Package == nil {
			continue
		}

		var streamCPE string
		if stream {
			streamCPE = r.Cpe
		}

		c, err := buildCriterion(*r.Package, streamCPE)
		if err != nil {
			slog.Warn("skip affected_release package of unexpected format", slog.String("vulnerability_id", fetched.Name), slog.String("cpe", r.Cpe), slog.String("package", *r.Package), slog.Any("err", err))
			continue
		}
		if c == nil {
			continue
		}
		cm[major] = append(cm[major], *c)
	}

	ds := make([]detectionTypes.Detection, 0, len(cm))
	for major, cs := range cm {
		// Sort to drop the duplicates.
		slices.SortFunc(cs, criterionTypes.Compare)
		ds = append(ds, detectionTypes.Detection{
			Ecosystem: ecosystemTypes.Ecosystem(fmt.Sprintf("%s:%s", ecosystemTypes.EcosystemTypeRedHat, major)),
			Conditions: []conditionTypes.Condition{{
				Criteria: criteriaTypes.Criteria{
					Operator: criteriaTypes.CriteriaOperatorTypeOR,
					Criterions: slices.CompactFunc(cs, func(x, y criterionTypes.Criterion) bool {
						return criterionTypes.Compare(x, y) == 0
					}),
				},
			}},
		})
	}
	return ds, nil
}

// rhelMajor returns the RHEL major release that a RHEL CPE names, and whether
// the CPE is that of an update stream: "9" for cpe:/o:redhat:enterprise_linux:9,
// cpe:/a:redhat:enterprise_linux:9 and cpe:/a:redhat:rhel_eus:9.6, "10" for
// cpe:/o:redhat:enterprise_linux:10.2 and cpe:/o:redhat:enterprise_linux_eus:10.0,
// "7" for cpe:/o:redhat:rhel_els:7, "2.1" for cpe:/o:redhat:enterprise_linux:2.1.
// Like vex v1, it accepts both the /o and the /a part, and an error for a RHEL
// CPE whose major is not a known one means the CPE format changed upstream, so
// the extraction fails loudly instead of losing every entry with that CPE.
//
// The fixes of the mainline (enterprise_linux) and of ELS (Extended Life Cycle
// Support, rhel_els) take part in detection. ELS continues the mainline after
// its end of maintenance, so its fixes are on the mainline's version line, above
// its last fix.
//
// The update streams branch off at a minor release: EUS (rhel_eus,
// enterprise_linux_eus), Enhanced EUS (rhel_eus_long_life), AUS, E4S, TUS and
// Mission Critical (rhel_mission_critical). Their fixes are recorded as
// unconverted criteria, which take no part in detection (see buildCriterion).
//
// It returns "" for every other CPE, whose entries are left out:
//
//   - a RHEL CPE with a variant (cpe:/a:redhat:enterprise_linux:8::nfv,
//     cpe:/o:redhat:enterprise_linux:9::fastdatapath, ...), which names an
//     add-on repository, and
//   - an add-on (rhel_extras, rhel_software_collections, ...) or a layered
//     product (cpe:/a:redhat:openshift:4.18::el9,
//     cpe:/a:redhat:logging:5.8::el9).
//
// vex v1 and csaf keep the update streams, the variants, the add-ons and the
// layered products apart from the mainline with the repositories that
// repository-to-cpe maps their CPE to. This extractor has no such restriction,
// and could not have one: enterprise_linux:9, rhel_eus:9.6 and most other RHEL
// CPEs of this API map to no repository. Without one, their fixes would be
// compared with the mainline's packages, and some are above the mainline's
// version line:
//
//   - the RHEL 8 fix for CVE-2025-10911 is libxslt-0:1.1.32-6.4.el8_10, and the
//     AUS 8.4 one libxslt-0:1.1.32-8.el8_4.1, so a RHEL 8 host with the fix
//     would still be reported; for CVE-2026-10758, liblerc-0:4.3.0-1.el10_3 in
//     RHEL 10.3 and liblerc-0:4.3.0-8.el10_0.1 in EUS 10.0 likewise, and
//   - the Fast Datapath libreswan-0:5.3.3-3.el9fdp (CVE-2026-77205) is compared
//     with RHEL 9's libreswan 4.
func rhelMajor(cpe string) (string, bool, error) {
	ss := strings.Split(cpe, ":")
	if len(ss) < 5 || ss[0] != "cpe" || (ss[1] != "/o" && ss[1] != "/a") || ss[2] != "redhat" {
		return "", false, nil
	}

	var stream bool
	switch ss[3] {
	case "enterprise_linux", "rhel_els":
	case "enterprise_linux_eus", "rhel_eus", "rhel_eus_long_life", "rhel_aus", "rhel_e4s", "rhel_tus", "rhel_mission_critical":
		stream = true
	default:
		return "", false, nil
	}

	major := func() string {
		if ss[3] == "enterprise_linux" && ss[4] == "2.1" {
			return "2.1"
		}
		lhs, _, _ := strings.Cut(ss[4], ".")
		switch lhs {
		case "3", "4", "5", "6", "7", "8", "9", "10":
			return lhs
		default:
			return ""
		}
	}()
	if major == "" {
		return "", false, errors.Errorf("no major version detected for RHEL CPE. cpe: %q", cpe)
	}

	if slices.ContainsFunc(ss[5:], func(s string) bool { return s != "" }) {
		return "", false, nil
	}

	return major, stream, nil
}

var (
	// nevrPattern matches a source RPM NEVR, e.g. "curl-0:8.6.0-3.el9".
	nevrPattern = regexp.MustCompile(`^([^/:]+)-([0-9]+:[^/:-]+-[^/:-]+)$`)

	// modulePattern matches a module build <name>:<stream>-<version>.<context>,
	// e.g. "redis:7-9050020250115104757.9", "php:7.4-8080020230118140634.cc342424".
	modulePattern = regexp.MustCompile(`^([^/:]+:[^/:]+)-[0-9]+\.[^/:.-]+$`)
)

// buildCriterion builds the criterion for the package of an affected_release
// entry, which is the fixed source RPM: Red Hat lists the NEVR of the SRPM that
// the advisory ships (arch=src in its CSAF), e.g. "ipa-0:4.4.0-14.el7_3.1.1",
// with no binary RPM named ipa.
//
// stream is the CPE of the update stream that the entry is for (see
// rhelMajor), or "" for the mainline and ELS. The fix of an update stream gets
// an unconverted criterion described as "update stream <CPE>", e.g. "update
// stream cpe:/a:redhat:rhel_eus:9.6": its EVR is a version that could be
// compared, but nothing tells a host of the stream apart, so it is recorded,
// not detected.
//
// A package that cannot be converted into a range gets an unconverted
// criterion as well, whichever stream it is for, which takes no part in
// detection and only records what Red Hat published:
//
//   - a module build ("redis:7-9050020250115104757.9"), whose RPMs the API does
//     not list, under the name <module>:<stream>, and
//   - an RPM of a module (its release with ".module+el"), without the
//     <module>:<stream> that would tell it apart from the non-modular package of
//     the same name. None is listed in this form as of 2026-11.
//
// It returns nil for a package that names no RPM: a container image
// ("<namespace>/<name>:<tag>", listed under some RHEL CPEs, e.g.
// "rhel9/toolbox:9.4-12.1725906880") and "kpatch-patch" with no version.
func buildCriterion(p, stream string) (*criterionTypes.Criterion, error) {
	if strings.Contains(p, "/") || p == "kpatch-patch" {
		return nil, nil
	}

	// A NEVR also matches modulePattern ("curl-0" being taken for the module
	// name), so it is matched first.
	if m := nevrPattern.FindStringSubmatch(p); m != nil {
		if strings.Contains(m[2], ".module+el") {
			return newUnconvertedCriterion(m[1], m[2], "module package without module info"), nil
		}
		if stream != "" {
			return newUnconvertedCriterion(m[1], m[2], fmt.Sprintf("update stream %s", stream)), nil
		}
		return &criterionTypes.Criterion{
			Type: criterionTypes.CriterionTypeVersion,
			Version: &vcTypes.Criterion{
				Vulnerable: true,
				FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
				Package: vcPackageTypes.Package{
					Type:   vcPackageTypes.PackageTypeSource,
					Source: &vcSourcePackageTypes.Package{Name: m[1]},
				},
				Affected: &affectedTypes.Affected{
					Type:  rangeTypes.RangeTypeRPM,
					Range: []rangeTypes.Range{{LessThan: m[2]}},
					Fixed: []string{m[2]},
				},
			},
		}, nil
	}

	if m := modulePattern.FindStringSubmatch(p); m != nil {
		return newUnconvertedCriterion(m[1], p, "module build without package list"), nil
	}

	return nil, errors.Errorf("unexpected package format. expected: %q, actual: %q", []string{"<name>-<epoch>:<version>-<release>", "<module>:<stream>-<version>.<context>", "<namespace>/<name>:<tag>", "kpatch-patch"}, p)
}

func newUnconvertedCriterion(name, fixed, description string) *criterionTypes.Criterion {
	return &criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeVersion,
		Version: &vcTypes.Criterion{
			Vulnerable: true,
			FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
			Package: vcPackageTypes.Package{
				Type:   vcPackageTypes.PackageTypeSource,
				Source: &vcSourcePackageTypes.Package{Name: name},
			},
			Affected: &affectedTypes.Affected{
				Type: rangeTypes.RangeTypeUnconverted,
				Published: &affectedTypes.Published{
					Fixed:       fixed,
					Description: description,
				},
			},
		},
	}
}

func buildSeverities(fetched cve.CVE) ([]severityTypes.Severity, error) {
	var ss []severityTypes.Severity

	if fetched.Cvss != nil && fetched.Cvss.CvssScoringVector != "" {
		v2, err := cvssV2Types.Parse(fetched.Cvss.CvssScoringVector)
		if err != nil {
			return nil, errors.Wrapf(err, "parse cvss v2. vector: %s", fetched.Cvss.CvssScoringVector)
		}
		ss = append(ss, severityTypes.Severity{
			Type:   severityTypes.SeverityTypeCVSSv2,
			Source: "secalert@redhat.com",
			CVSSv2: v2,
		})
	}

	if fetched.Cvss3 != nil && fetched.Cvss3.Cvss3ScoringVector != "" {
		switch {
		case strings.HasPrefix(fetched.Cvss3.Cvss3ScoringVector, "CVSS:3.0"):
			v30, err := cvssV30Types.Parse(fetched.Cvss3.Cvss3ScoringVector)
			if err != nil {
				return nil, errors.Wrapf(err, "parse cvss v3.0. vector: %s", fetched.Cvss3.Cvss3ScoringVector)
			}
			ss = append(ss, severityTypes.Severity{
				Type:    severityTypes.SeverityTypeCVSSv30,
				Source:  "secalert@redhat.com",
				CVSSv30: v30,
			})
		case strings.HasPrefix(fetched.Cvss3.Cvss3ScoringVector, "CVSS:3.1"):
			v31, err := cvssV31Types.Parse(fetched.Cvss3.Cvss3ScoringVector)
			if err != nil {
				return nil, errors.Wrapf(err, "parse cvss v3.1. vector: %s", fetched.Cvss3.Cvss3ScoringVector)
			}
			ss = append(ss, severityTypes.Severity{
				Type:    severityTypes.SeverityTypeCVSSv31,
				Source:  "secalert@redhat.com",
				CVSSv31: v31,
			})
		default:
			return nil, errors.Errorf("unexpected CVSS v3 vector. expected: %q, actual: %q", []string{"CVSS:3.0/...", "CVSS:3.1/..."}, fetched.Cvss3.Cvss3ScoringVector)
		}
	}

	if fetched.ThreatSeverity != nil {
		ss = append(ss, severityTypes.Severity{
			Type:   severityTypes.SeverityTypeVendor,
			Source: "secalert@redhat.com",
			Vendor: fetched.ThreatSeverity,
		})
	}

	return ss, nil
}

func buildCWE(fetched cve.CVE) []cweTypes.CWE {
	if fetched.Cwe == nil || *fetched.Cwe == "" {
		return nil
	}
	return []cweTypes.CWE{{
		Source: "secalert@redhat.com",
		CWE:    []string{*fetched.Cwe},
	}}
}

func buildMitigations(fetched cve.CVE) []remediationTypes.Remediation {
	if fetched.Mitigation == nil || fetched.Mitigation.Value == "" {
		return nil
	}
	return []remediationTypes.Remediation{{
		Source:      "secalert@redhat.com",
		Description: fetched.Mitigation.Value,
	}}
}

func buildReferences(fetched cve.CVE) []referenceTypes.Reference {
	var refs []referenceTypes.Reference

	if fetched.Bugzilla.URL != "" {
		refs = append(refs, referenceTypes.Reference{
			Source: "secalert@redhat.com",
			URL:    fetched.Bugzilla.URL,
		})
	}

	for _, r := range fetched.References {
		for u := range strings.SplitSeq(r, "\n") {
			u = strings.TrimSpace(u)
			if u != "" {
				refs = append(refs, referenceTypes.Reference{
					Source: "secalert@redhat.com",
					URL:    u,
				})
			}
		}
	}

	return refs
}
