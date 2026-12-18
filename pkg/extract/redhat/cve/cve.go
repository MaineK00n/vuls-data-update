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
		Extracted: utilgit.GetExtractedRepository(options.dir),
	}, false); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "datasource.json"))
	}

	return nil
}

// The Red Hat CVE API (Security Data API) provides two types of package information:
//
//  1. affected_release: Lists the fixed source RPM in NEVR format (e.g. "curl-0:8.6.0-3.el9")
//     alongside a CPE identifying the product (e.g. "cpe:/o:redhat:enterprise_linux:9").
//     It is recorded as unconverted criteria (see buildDetections), which take no part in
//     detection: the fix of a source RPM cannot be compared with what a scanner knows of a
//     host (see buildCriterion). ~6% of the RHEL entries use the modular format (e.g.
//     "redis:7-9050020250115104757.9"), which identifies a module build, not its RPMs.
//
//  2. package_state: Lists package names with a fix_state (e.g. "Affected", "Will not fix").
//     These have no version constraints because the packages are unfixed, meaning all versions
//     are affected. It is not extracted.
//
// For detecting Red Hat vulnerabilities, use the VEX, CSAF or OVAL data sources, which name
// the binary packages and keep the RHEL update streams, the add-ons and the layered
// products apart with repositories.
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

// buildDetections builds a Detection per RHEL major from affected_release,
// whose criteria are all unconverted (see buildCriterion for why): they accept
// nothing, so the Detection records the fixes for a reader of the data without
// taking part in detection. Identical criteria get one, e.g. a NEVR listed
// under both CPE parts (cpe:/o:redhat:enterprise_linux:9 and
// cpe:/a:redhat:enterprise_linux:9) with the same product_name and advisory.
// A fix listed for several products or advisories, e.g. a module build for
// rhel_aus:8.4, rhel_tus:8.4 and rhel_e4s:8.4, gets one criterion per product
// and advisory, which tell them apart.
func buildDetections(fetched cve.CVE) ([]detectionTypes.Detection, error) {
	cm := make(map[string][]criterionTypes.Criterion)
	for _, r := range fetched.AffectedRelease {
		major, err := rhelMajor(r.Cpe)
		if err != nil {
			if errors.Is(err, errUnknownVariant) {
				slog.Warn("skip affected_release entry of an unknown RHEL CPE variant", slog.String("vulnerability_id", fetched.Name), slog.String("cpe", r.Cpe))
				continue
			}
			return nil, errors.Wrapf(err, "detect major version of %q", r.Cpe)
		}
		if major == "" || r.Package == nil {
			continue
		}

		c, err := buildCriterion(*r.Package, r.Cpe, r.ProductName, r.Advisory)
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

// errUnknownVariant is what rhelMajor answers for a RHEL CPE whose variant
// (cpe:/o:redhat:enterprise_linux:9::<variant>) is in neither of its lists.
var errUnknownVariant = errors.New("unknown RHEL CPE variant")

// rhelMajor returns the RHEL major release that a RHEL CPE names: "9" for
// cpe:/o:redhat:enterprise_linux:9, cpe:/a:redhat:enterprise_linux:9,
// cpe:/a:redhat:rhel_eus:9.6 and cpe:/a:redhat:rhel_eus:9.4::nfv, "10" for
// cpe:/o:redhat:enterprise_linux:10.2 and cpe:/o:redhat:enterprise_linux_eus:10.0,
// "7" for cpe:/o:redhat:rhel_els:7, "2.1" for cpe:/o:redhat:enterprise_linux:2.1.
// Like vex v1, it accepts both the /o and the /a part, and an error for a RHEL
// CPE with no version or a major that is not a known one means the CPE format
// changed upstream, so the extraction fails loudly instead of losing every
// entry with that CPE.
//
// The RHEL CPEs are those of the mainline (enterprise_linux), of ELS (Extended
// Life Cycle Support, rhel_els), and of the update streams that branch off at a
// minor release: EUS (rhel_eus, enterprise_linux_eus), Enhanced EUS
// (rhel_eus_long_life), AUS, E4S, TUS and Mission Critical
// (rhel_mission_critical).
//
// A RHEL CPE can name a variant, a repository of the product, as its last
// part. These variants carry RHEL's own builds, and are accepted like the plain
// CPE:
//
//   - baseos, appstream, crb, nfv, realtime, highavailability, resilientstorage,
//     sap, sap_hana and extensions, the repositories of RHEL 8 and later. Red
//     Hat's VEX names cpe:/o:redhat:enterprise_linux:9::baseos and
//     cpe:/a:redhat:enterprise_linux:9::appstream "Red Hat Enterprise Linux
//     BaseOS (v. 9)" and "Red Hat Enterprise Linux AppStream (v. 9)" (CVE-2024-6923),
//     and uses them for the update streams too (rhel_eus:9.2::appstream).
//   - server, client, workstation and computenode, the variants of RHEL 5 to 7,
//     which repository-to-cpe maps to the RHEL repositories
//     (enterprise_linux:7::server to rhel-7-server-rpms, rhel_eus:7.6::server
//     to rhel-7-server-eus-rpms, ...).
//
// Since the upstream update of 2026-11-27, many fixes are listed only under a
// variant, e.g. the EUS 9.4 kernel fix of CVE-2019-25162,
// kernel-0:5.14.0-427.57.1.el9_4, only under rhel_eus:9.4::crb, ::nfv and
// ::realtime. No entry names baseos, appstream, server, client, workstation or
// computenode as of 2026-12-02; they are accepted so that a later relabel to
// them is recorded rather than left out.
//
// It returns "" for every other CPE, whose entries are left out, being no fix of
// a RHEL package:
//
//   - a RHEL CPE with a variant that ships other builds: fastdatapath (the Fast
//     Datapath libreswan-0:5.3.3-3.el9fdp in CVE-2026-77205, beside RHEL 9's
//     libreswan 4), hypervisor and hypervisor_power (Red Hat Virtualization), and
//     supplementary (IBM Java, whose entries name "Red Hat Enterprise Linux 8"
//     as their product, so under redhat:8 they would read as RHEL's fixes), and
//   - an add-on (rhel_extras, rhel_software_collections, ...) or a layered
//     product (cpe:/a:redhat:openshift:4.18::el9,
//     cpe:/a:redhat:logging:5.8::el9).
//
// vex v1 and csaf keep these apart with the repositories that repository-to-cpe
// maps their CPE to; enterprise_linux:9, rhel_eus:9.6 and most other RHEL CPEs
// of this API map to no repository.
//
// A variant in neither list, or another part after the version, is answered
// with errUnknownVariant, and the caller leaves the entry out with a warning:
// it can be a repository of RHEL's own builds, as crb and nfv are, or of other
// builds, as supplementary is, so it is not recorded before someone has looked
// at it, but silently leaving it out would hide a relabel like the one of
// 2026-11-27. Failing the extraction would stop the whole data source over
// entries that only feed unconverted criteria.
func rhelMajor(cpe string) (string, error) {
	ss := strings.Split(cpe, ":")
	if len(ss) < 4 || ss[0] != "cpe" || (ss[1] != "/o" && ss[1] != "/a") || ss[2] != "redhat" {
		return "", nil
	}

	if ss[3] != "enterprise_linux" && ss[3] != "rhel_els" && !isUpdateStreamProduct(ss[3]) {
		return "", nil
	}

	major := func() string {
		if len(ss) < 5 {
			return ""
		}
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
		return "", errors.Errorf("no major version detected for RHEL CPE. cpe: %q", cpe)
	}

	if !slices.ContainsFunc(ss[5:], func(s string) bool { return s != "" }) {
		return major, nil
	}
	if len(ss) != 7 || ss[5] != "" {
		return "", errors.Wrapf(errUnknownVariant, "cpe: %q", cpe)
	}
	switch ss[6] {
	case "baseos", "appstream", "crb", "nfv", "realtime", "highavailability", "resilientstorage", "sap", "sap_hana", "extensions",
		"server", "client", "workstation", "computenode":
		return major, nil
	case "fastdatapath", "hypervisor", "hypervisor_power", "supplementary":
		return "", nil
	default:
		return "", errors.Wrapf(errUnknownVariant, "cpe: %q", cpe)
	}
}

var (
	// nevrPattern matches a source RPM NEVR, e.g. "curl-0:8.6.0-3.el9".
	nevrPattern = regexp.MustCompile(`^([^/:]+)-([0-9]+:[^/:-]+-[^/:-]+)$`)

	// modulePattern matches a module build <name>:<stream>-<version>.<context>,
	// e.g. "redis:7-9050020250115104757.9", "php:7.4-8080020230118140634.cc342424".
	modulePattern = regexp.MustCompile(`^([^/:]+:[^/:]+)-[0-9]+\.[^/:.-]+$`)
)

// buildCriterion builds the unconverted criterion for the package of an
// affected_release entry, which takes no part in detection. Its Published
// holds what Red Hat publishes in the entry, and nothing generated: Fixed is
// the EVR of a NEVR ("0:13.13-1.el9_0") or the module build as published,
// Description the entry's product_name ("Red Hat Enterprise Linux 9", "Red Hat
// Enterprise Linux 8.4 Advanced Mission Critical Update Support"), which tells
// the mainline and each update stream apart, and URL the advisory's errata
// page (see errataURL). The package is the SRPM's name, or <module>:<stream>
// for a module build.
//
// No package of this API can be converted into a range:
//
//   - a source RPM NEVR of the mainline or ELS, e.g. "perl-4:5.16.3-299.el7_9".
//     Red Hat lists the NEVR of the SRPM that the advisory ships (arch=src in
//     its CSAF), not its binary RPMs. A scanner does not know a host's SRPM
//     epoch: SOURCERPM has none, so vuls gives the source package the epoch of
//     a binary RPM built from it, and binary RPMs can have another epoch than
//     their SRPM's. In RHSA-2021:0343, perl has epoch 4, perl-CPAN 0 and
//     perl-Pod-Escapes 1, so a host with the fix would be reported. In
//     RHSA-2023:1593, httpd has epoch 0 and mod_ssl 1, so a host without the
//     fix would not. A criterion that compares right names the binary RPMs, as
//     VEX and CSAF do.
//   - a source RPM NEVR of an update stream (see rhelMajor), e.g. one for
//     rhel_eus:9.6: the same epoch problem, and the fix is for that stream
//     only, while nothing tells a host of the stream apart (the CPEs map to no
//     repository). It can be above the mainline's: in CVE-2025-10911, AUS 8.4
//     has libxslt-0:1.1.32-8.el8_4.1 and RHEL 8 libxslt-0:1.1.32-6.4.el8_10.
//   - a module build ("redis:7-9050020250115104757.9"), whose RPMs the API does
//     not list.
//   - an RPM of a module (its release with ".module+el"), without the
//     <module>:<stream> that would tell it apart from the non-modular package of
//     the same name. None is listed in this form as of 2026-11.
//
// Its Reason is UnconvertedReasonNoRepository for a fix of an update stream
// (cpe, see isUpdateStream), which a list of the binary RPMs would not convert
// either, and UnconvertedReasonNoBinaryPackage for the others.
//
// It returns nil for a package that names no RPM: a container image
// ("<namespace>/<name>:<tag>", listed under some RHEL CPEs, e.g.
// "rhel9/toolbox:9.4-12.1725906880") and "kpatch-patch" with no version.
func buildCriterion(p, cpe, productName, advisory string) (*criterionTypes.Criterion, error) {
	if strings.Contains(p, "/") || p == "kpatch-patch" {
		return nil, nil
	}

	reason := affectedTypes.UnconvertedReasonNoBinaryPackage
	if isUpdateStream(cpe) {
		reason = affectedTypes.UnconvertedReasonNoRepository
	}

	// A NEVR also matches modulePattern ("curl-0" being taken for the module
	// name), so it is matched first.
	if m := nevrPattern.FindStringSubmatch(p); m != nil {
		return newUnconvertedCriterion(m[1], reason, affectedTypes.Published{Fixed: m[2], Description: productName, URL: errataURL(advisory)}), nil
	}

	if m := modulePattern.FindStringSubmatch(p); m != nil {
		return newUnconvertedCriterion(m[1], reason, affectedTypes.Published{Fixed: p, Description: productName, URL: errataURL(advisory)}), nil
	}

	return nil, errors.Errorf("unexpected package format. expected: %q, actual: %q", []string{"<name>-<epoch>:<version>-<release>", "<module>:<stream>-<version>.<context>", "<namespace>/<name>:<tag>", "kpatch-patch"}, p)
}

// advisoryPattern matches a Red Hat advisory ID, e.g. "RHSA-2026:29975".
var advisoryPattern = regexp.MustCompile(`^RH[SBE]A-[0-9]{4}:[0-9]+$`)

// errataURL returns the errata page of an advisory, in the form vex v1 and v2
// give their advisory references, or "" for an advisory that is not a Red Hat
// one (RHSA, RHBA or RHEA). Every RHEL entry of this API has one as of
// 2026-11.
func errataURL(advisory string) string {
	if !advisoryPattern.MatchString(advisory) {
		return ""
	}
	return fmt.Sprintf("https://access.redhat.com/errata/%s", advisory)
}

// isUpdateStream reports whether a RHEL CPE that rhelMajor accepts names an
// update stream (EUS, Enhanced EUS, AUS, E4S, TUS or Mission Critical) rather
// than the mainline or ELS. ELS is not one: it carries on the mainline of a
// major release once its maintenance ends, rather than branching off beside
// it, so the binary RPMs would convert its fixes as they would the
// mainline's.
func isUpdateStream(cpe string) bool {
	ss := strings.Split(cpe, ":")
	return len(ss) >= 4 && isUpdateStreamProduct(ss[3])
}

// isUpdateStreamProduct reports whether the product of a RHEL CPE is an update
// stream. rhelMajor accepts these, the mainline and ELS, so that a stream added
// here is both accepted and told apart from the mainline.
func isUpdateStreamProduct(product string) bool {
	switch product {
	case "enterprise_linux_eus", "rhel_eus", "rhel_eus_long_life", "rhel_aus", "rhel_e4s", "rhel_tus", "rhel_mission_critical":
		return true
	default:
		return false
	}
}

func newUnconvertedCriterion(name string, reason affectedTypes.UnconvertedReason, published affectedTypes.Published) *criterionTypes.Criterion {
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
				Type:      rangeTypes.RangeTypeUnconverted,
				Reason:    reason,
				Published: &published,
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
