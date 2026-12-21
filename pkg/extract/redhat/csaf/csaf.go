package csaf

import (
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"hash/fnv"
	"io/fs"
	"log/slog"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"unicode"

	"github.com/package-url/packageurl-go"
	"github.com/pkg/errors"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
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
	vcBinaryPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/binary"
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
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/csaf"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/redhat/repository2cpe"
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
	csafDir string
	r       *utiljson.JSONReader
}

func Extract(csafDir, repository2cpeDir string, opts ...Option) error {
	options := &options{
		dir: filepath.Join(util.CacheDir(), "extract", "redhat", "csaf"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Extract RedHat CSAF")
	csafRoot, err := util.RawDir(csafDir)
	if err != nil {
		return errors.Wrapf(err, "find raw dir of %s", csafDir)
	}
	repository2cpeRoot, err := util.RawDir(repository2cpeDir)
	if err != nil {
		return errors.Wrapf(err, "find raw dir of %s", repository2cpeDir)
	}

	br := utiljson.NewJSONReader()
	var r2c repository2cpe.RepositoryToCPE
	if err := br.Read(filepath.Join(repository2cpeRoot, "repository-to-cpe.json"), repository2cpeDir, &r2c); err != nil {
		return errors.Wrapf(err, "read %s", filepath.Join(repository2cpeRoot, "repository-to-cpe.json"))
	}
	cpe2repository := make(map[string][]string)
	for repo, d := range r2c.Data {
		for _, cpe := range d.Cpes {
			cpe2repository[cpe] = append(cpe2repository[cpe], repo)
		}
	}

	if err := filepath.WalkDir(csafRoot, func(path string, d fs.DirEntry, err error) error {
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
			csafDir: csafDir,
			r:       br.Copy(),
		}

		var adv csaf.CSAF
		if err := e.r.Read(path, e.csafDir, &adv); err != nil {
			return errors.Wrapf(err, "read %s", path)
		}

		// https://issues.redhat.com/browse/SECDATA-1115?focusedId=28089765&page=com.atlassian.jira.plugin.system.issuetabpanels:comment-tabpanel#comment-28089765
		if adv.Document.Tracking.ID == "RHSA-2023:6529" {
			return nil
		}

		extracted, err := e.extract(adv, cpe2repository)
		if err != nil {
			return errors.Wrapf(err, "extract %s", path)
		}

		ss, err := util.Split(string(extracted.ID), "-", ":")
		if err != nil {
			return errors.Wrapf(err, "unexpected ID format. expected: %q, actual: %q", "(RHSA|RHBA|RHEA)-<year>:<ID>", extracted.ID)
		}

		p, err := utilfilepath.Join(options.dir, "data", ss[0], ss[1], fmt.Sprintf("%s.json", extracted.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, extracted, true); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}

		return nil
	}); err != nil {
		return errors.Wrapf(err, "walk %s", csafRoot)
	}

	if err := util.Write(filepath.Join(options.dir, "datasource.json"), datasourceTypes.DataSource{
		ID:   sourceTypes.RedHatCSAF,
		Name: new("RedHat Enterprise Linux CSAF"),
		Raw: func() []repositoryTypes.Repository {
			var rs []repositoryTypes.Repository
			r1, _ := utilgit.GetDataSourceRepository(csafDir)
			if r1 != nil {
				rs = append(rs, *r1)
			}
			r2, _ := utilgit.GetDataSourceRepository(repository2cpeDir)
			if r2 != nil {
				rs = append(rs, *r2)
			}
			return rs
		}(),
		Extracted: utilgit.GetExtractedRepository(options.dir),
	}, false); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "datasource.json"))
	}

	return nil
}

func (e extractor) extract(adv csaf.CSAF, c2r map[string][]string) (dataTypes.Data, error) {
	pm, err := walkProductTree(adv.ProductTree, c2r)
	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "walk product_tree")
	}

	vassm, vm, err := walkVulnerabilities(adv.Vulnerabilities, slices.Collect(maps.Keys(pm)))
	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "walk vulnerabilities")
	}

	vassGroupToPids, err := invertVassGroup(vassm, pm)
	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "inverse pids")
	}

	as, vs, ds, err := buildDataComponents(advisoryContentTypes.Content{
		ID:    advisoryContentTypes.AdvisoryID(adv.Document.Tracking.ID),
		Title: adv.Document.Title,
		Description: func() string {
			if i := slices.IndexFunc(adv.Document.Notes, func(e csaf.Note) bool {
				return e.Category == "general" && e.Title == "Details"
			}); i != -1 {
				return adv.Document.Notes[i].Text
			}
			return ""
		}(),
		Severity: []severityTypes.Severity{{
			Type:   severityTypes.SeverityTypeVendor,
			Source: "secalert@redhat.com",
			Vendor: &adv.Document.AggregateSeverity.Text,
		}},
		References: func() []referenceTypes.Reference {
			rs := make([]referenceTypes.Reference, 0, len(adv.Document.References))
			for _, r := range adv.Document.References {
				rs = append(rs, referenceTypes.Reference{
					Source: "secalert@redhat.com",
					URL:    r.URL,
				})
			}
			return rs
		}(),
		Published: utiltime.Parse([]string{"2006-01-02T15:04:05-07:00"}, adv.Document.Tracking.InitialReleaseDate),
		Modified:  utiltime.Parse([]string{"2006-01-02T15:04:05-07:00"}, adv.Document.Tracking.CurrentReleaseDate),
	}, vm, pm, vassGroupToPids)

	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "build data components")
	}

	return dataTypes.Data{
		ID:              dataTypes.RootID(adv.Document.Tracking.ID),
		Advisories:      as,
		Vulnerabilities: vs,
		Detections:      ds,
		DataSource: sourceTypes.Source{
			ID:   sourceTypes.RedHatCSAF,
			Raws: e.r.Paths(),
		},
	}, nil
}

type product struct {
	major           string
	name            string
	version         string
	arch            string
	modularitylabel string
	cpe             string
	repositories    []string
}

type assessment struct {
	Advisory   string
	Severity   severity
	Status     status
	Mitigation string
	Workaround string
}
type severity struct {
	Cvss2  string
	Cvss3  string
	Impact string
}
type status struct {
	ProductStatus  string
	AffectedStatus string
}

func walkProductTree(pt csaf.ProductTree, c2r map[string][]string) (map[csaf.ProductID][]product, error) {
	var f func(m map[csaf.ProductID]csaf.FullProductName, branch csaf.Branch) error
	f = func(m map[csaf.ProductID]csaf.FullProductName, branch csaf.Branch) error {
		for _, b := range branch.Branches {
			if err := f(m, b); err != nil {
				return errors.Wrap(err, "walk product_tree")
			}
		}
		switch branch.Category {
		case "vendor", "product_family", "architecture":
			return nil
		case "product_name", "product_version":
			if branch.Product == nil {
				return errors.New("branch product is nil")
			}
			m[branch.Product.ProductID] = *branch.Product
			return nil
		default:
			return errors.Errorf("unexpected branch category. expected: %q, actual: %q", []string{"vendor", "product_family", "product_name", "product_version", "architecture"}, branch.Category)
		}
	}

	fpnm := make(map[csaf.ProductID]csaf.FullProductName)
	for _, b := range pt.Branches {
		if err := f(fpnm, b); err != nil {
			return nil, errors.Wrap(err, "walk product_tree")
		}
	}

	rm := make(map[csaf.ProductID][]csaf.ProductID)
	for _, r := range pt.Relationships {
		rm[r.FullProductName.ProductID] = append(rm[r.FullProductName.ProductID], r.ProductReference, r.RelatesToProductReference)
	}

	var f2 func(tree map[csaf.ProductID][]csaf.ProductID, node csaf.ProductID) []csaf.ProductID
	f2 = func(tree map[csaf.ProductID][]csaf.ProductID, node csaf.ProductID) []csaf.ProductID {
		if _, ok := tree[node]; !ok {
			return []csaf.ProductID{node}
		}

		var leaves []csaf.ProductID
		for _, n := range tree[node] {
			leaves = append(leaves, f2(tree, n)...)
		}
		return leaves
	}

	pm := make(map[csaf.ProductID][]product)
	for root := range func() map[csaf.ProductID]struct{} {
		rs := make(map[csaf.ProductID]struct{}, len(rm))
		for id := range rm {
			rs[id] = struct{}{}
		}
		for _, r := range pt.Relationships {
			delete(rs, r.RelatesToProductReference)
		}
		return rs
	}() {
		p, err := func() (*product, error) {
			var p product
			for _, id := range f2(rm, root) {
				fpn, ok := fpnm[id]
				if !ok {
					return nil, errors.Errorf("%q makes up %q cannot be found within branches", id, root)
				}

				if fpn.ProductIdentificationHelper == nil {
					continue
				}

				if fpn.ProductIdentificationHelper.Hashes != nil || fpn.ProductIdentificationHelper.ModuleNumbers != nil || fpn.ProductIdentificationHelper.SBOMURLs != nil || fpn.ProductIdentificationHelper.SerialNumbers != nil || fpn.ProductIdentificationHelper.SKUs != nil || fpn.ProductIdentificationHelper.XGenericURIs != nil {
					return nil, errors.New("unexpected product identification helper method")
				}

				if fpn.ProductIdentificationHelper.CPE != "" {
					p.cpe = fpn.ProductIdentificationHelper.CPE
					p.repositories = c2r[fpn.ProductIdentificationHelper.CPE]
				}

				if fpn.ProductIdentificationHelper.PURL != "" {
					switch {
					case strings.HasPrefix(fpn.ProductIdentificationHelper.PURL, "pkg:rpm/"):
						instance, err := packageurl.FromString(fpn.ProductIdentificationHelper.PURL)
						if err != nil {
							return nil, errors.Wrapf(err, "parse %q", fpn.ProductIdentificationHelper.PURL)
						}
						m := instance.Qualifiers.Map()

						switch rpmmod := m["rpmmod"]; rpmmod {
						case "":
							switch instance.Version {
							case "":
								return nil, errors.Errorf("unexpected purl format. expected: %q, actual: %q", "pkg:rpm/redhat/<name>@<version>?arch=<arch>(&epoch=<epoch>)", fpn.ProductIdentificationHelper.PURL)
							default:
								p.name = instance.Name
								p.version = func() string {
									if n, ok := m["epoch"]; ok {
										return fmt.Sprintf("%s:%s", n, instance.Version)
									}
									return fmt.Sprintf("0:%s", instance.Version)
								}()

								// source rpm: 'arch=src'
								// binary rpm: 'arch=<arch>'
								switch m["arch"] {
								case "":
									return nil, errors.Errorf("unexpected purl format. expected: %q, actual: %q", "pkg:rpm/redhat/<name>@<version>?arch=<arch>(&epoch=<epoch>)", fpn.ProductIdentificationHelper.PURL)
								default:
									p.arch = m["arch"]
								}
							}
						default:
							switch instance.Version {
							case "":
								return nil, errors.Errorf("unexpected purl format. expected: %q, actual: %q", "pkg:rpm/redhat/<name>@<version>?arch=<arch>(&epoch=<epoch>)&rpmmod=<<module>:<stream>:<version>:<context>(:<arch>)>", fpn.ProductIdentificationHelper.PURL)
							default:
								ss := strings.Split(rpmmod, ":")
								if len(ss) < 4 {
									return nil, errors.Errorf("unexpected purl format. expected: %q, actual: %q", "pkg:rpm/redhat/<name>@<version>?arch=<arch>(&epoch=<epoch>)&rpmmod=<<module>:<stream>:<version>:<context>(:<arch>)>", fpn.ProductIdentificationHelper.PURL)
								}
								p.modularitylabel = fmt.Sprintf("%s:%s", ss[0], ss[1])
								p.name = instance.Name
								p.version = func() string {
									if n, ok := m["epoch"]; ok {
										return fmt.Sprintf("%s:%s", n, instance.Version)
									}
									return fmt.Sprintf("0:%s", instance.Version)
								}()

								// source rpm: 'arch=src'
								// binary rpm: 'arch=<arch>'
								switch m["arch"] {
								case "":
									return nil, errors.Errorf("unexpected purl format. expected: %q, actual: %q", "pkg:rpm/redhat/<name>@<version>?arch=<arch>(&epoch=<epoch>)&rpmmod=<<module>:<stream>:<version>:<context>(:<arch>)>", fpn.ProductIdentificationHelper.PURL)
								default:
									p.arch = m["arch"]
								}
							}
						}
					default:
						for _, s := range []string{"pkg:oci/", "pkg:maven/", "pkg:generic/", "pkg:koji/", "pkg:npm/"} {
							if strings.HasPrefix(fpn.ProductIdentificationHelper.PURL, s) {
								return nil, nil
							}
						}
						return nil, errors.Errorf("unexpected purl format. expected: %q, actual: %q", []string{"pkg:rpm/...", "pkg:oci/...", "pkg:maven/...", "pkg:generic/...", "pkg:koji/...", "pkg:npm/..."}, fpn.ProductIdentificationHelper.PURL)
					}
				}
			}
			return &p, nil
		}()
		if err != nil {
			return nil, errors.Wrapf(err, "combine %q", root)
		}
		if p == nil {
			pm[root] = nil
			continue
		}

		majors, err := func() ([]string, error) {
			var vs []string
			for _, r := range p.repositories {
				switch {
				case strings.Contains(r, "rhel-4-"):
					if !slices.Contains(vs, "4") {
						vs = append(vs, "4")
					}
				case strings.Contains(r, "rhel-5-"),
					strings.Contains(r, "rhel-server-5-"):
					if !slices.Contains(vs, "5") {
						vs = append(vs, "5")
					}
				case strings.Contains(r, "rhel-6-"),
					strings.Contains(r, "rhel-server-6-"),
					strings.Contains(r, "rhel-hpc-node-6-"),
					strings.Contains(r, "rhel-server-ost-6-"),
					strings.Contains(r, "rhel-server-dts2-6-"), strings.Contains(r, "rhel-workstation-dts2-6-"),
					strings.Contains(r, "rhel-server-ose-infra-6-"), strings.Contains(r, "rhel-server-ose-jbosseap-6-"), strings.Contains(r, "rhel-server-ose-node-6-"), strings.Contains(r, "rhel-server-ose-rhc-6-"),
					strings.Contains(r, "rhel-server-ose-1.2-infra-6-"), strings.Contains(r, "rhel-server-ose-1.2-jbosseap-6-"), strings.Contains(r, "rhel-server-ose-1.2-node-6-"), strings.Contains(r, "rhel-server-ose-1.2-rhc-6-"),
					strings.Contains(r, "rhel-server-rhscl-6-"), strings.Contains(r, "rhel-workstation-rhscl-6-"),
					strings.Contains(r, "rhel-x86_64-6-"):
					if !slices.Contains(vs, "6") {
						vs = append(vs, "6")
					}
				case strings.Contains(r, "rhel-7-"),
					strings.Contains(r, "rhel-x86_64-server-7-"),
					strings.Contains(r, "rhel-server-rhscl-7-"), strings.Contains(r, "rhel-workstation-rhscl-7-"):
					if !slices.Contains(vs, "7") {
						vs = append(vs, "7")
					}
				case strings.Contains(r, "rhel-8-"):
					if !slices.Contains(vs, "8") {
						vs = append(vs, "8")
					}
				case strings.Contains(r, "rhel-9-"):
					if !slices.Contains(vs, "9") {
						vs = append(vs, "9")
					}
				case strings.Contains(r, "rhel-10-"):
					if !slices.Contains(vs, "10") {
						vs = append(vs, "10")
					}
				default:
				}
			}

			switch len(vs) {
			case 0:
				// Red Hat identifies a RHEL major release with either part:
				// cpe:/o:redhat:enterprise_linux:<major> or
				// cpe:/a:redhat:enterprise_linux:<major> (see vex/v1, #1034),
				// so accept both for every major, as vex/v1 does.
				switch {
				case strings.HasPrefix(p.cpe, "cpe:/o:redhat:enterprise_linux:2.1"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:enterprise_linux:2.1"):
					return []string{"2.1"}, nil
				case strings.HasPrefix(p.cpe, "cpe:/o:redhat:enterprise_linux:3"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:enterprise_linux:3"),
					strings.HasPrefix(p.cpe, "cpe:/o:redhat:rhel_els:3"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:rhel_extras:3"),
					strings.HasSuffix(p.cpe, "::el3"):
					return []string{"3"}, nil
				case strings.HasPrefix(p.cpe, "cpe:/o:redhat:enterprise_linux:4"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:enterprise_linux:4"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:rhel_extras:4"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:rhel_extras_sap:4"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:rhel_cluster:4"),
					strings.HasSuffix(p.cpe, ":el4"), strings.HasSuffix(p.cpe, "::el4"):
					return []string{"4"}, nil
				case strings.HasPrefix(p.cpe, "cpe:/o:redhat:enterprise_linux:5"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:enterprise_linux:5"),
					strings.HasPrefix(p.cpe, "cpe:/o:redhat:rhel_eus:5"),
					strings.HasPrefix(p.cpe, "cpe:/o:redhat:rhel_mission_critical:5"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:rhel_cluster_storage:5"),
					strings.HasSuffix(p.cpe, "::el5"):
					return []string{"5"}, nil
				case strings.HasPrefix(p.cpe, "cpe:/o:redhat:enterprise_linux:6"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:enterprise_linux:6"),
					strings.HasPrefix(p.cpe, "cpe:/o:redhat:rhel_eus:6"),
					strings.HasSuffix(p.cpe, "::el6"):
					return []string{"6"}, nil
				case strings.HasPrefix(p.cpe, "cpe:/o:redhat:enterprise_linux:7"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:enterprise_linux:7"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:rhel_atomic:7"),
					strings.HasSuffix(p.cpe, "::el7"):
					return []string{"7"}, nil
				case strings.HasPrefix(p.cpe, "cpe:/o:redhat:enterprise_linux:8"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:enterprise_linux:8"),
					strings.HasSuffix(p.cpe, "::el8"):
					return []string{"8"}, nil
				case strings.HasPrefix(p.cpe, "cpe:/o:redhat:enterprise_linux:9"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:enterprise_linux:9"),
					strings.HasSuffix(p.cpe, "::el9"):
					return []string{"9"}, nil
				case strings.HasPrefix(p.cpe, "cpe:/o:redhat:enterprise_linux:10"),
					strings.HasPrefix(p.cpe, "cpe:/a:redhat:enterprise_linux:10"),
					strings.HasSuffix(p.cpe, "::el10"):
					return []string{"10"}, nil
				default:
					switch {
					case strings.HasPrefix(string(root), "3AS-"), strings.HasPrefix(string(root), "3ES-"), strings.HasPrefix(string(root), "3WS-"):
						return []string{"3"}, nil
					case strings.HasPrefix(string(root), "4AS-"), strings.HasPrefix(string(root), "4ES-"), strings.HasPrefix(string(root), "4WS-"):
						return []string{"4"}, nil
					case strings.HasPrefix(string(root), "5Server-"):
						return []string{"5"}, nil
					default:
						if p.version != "" {
							if p.modularitylabel != "" {
								if _, rhs, ok := strings.Cut(p.version, ".module+el"); ok {
									var sb strings.Builder
									for _, r := range rhs {
										if !unicode.IsDigit(r) {
											break
										}
										if _, err := sb.WriteRune(r); err != nil {
											return nil, errors.Wrapf(err, "write rune %q", r)
										}
									}
									if sb.Len() < 1 {
										return nil, errors.Errorf("unexpected version format. expected: %q, actual: %q", ".*\\.module+el<major>.*", p.version)
									}
									return []string{sb.String()}, nil
								}
							} else {
								if _, rhs, ok := strings.Cut(p.version, ".el"); ok {
									var sb strings.Builder
									for _, r := range rhs {
										if !unicode.IsDigit(r) {
											break
										}
										if _, err := sb.WriteRune(r); err != nil {
											return nil, errors.Wrapf(err, "write rune %q", r)
										}
									}
									if sb.Len() < 1 {
										return nil, errors.Errorf("unexpected version format. expected: %q, actual: %q", ".*\\.el<major>.*", p.version)
									}
									return []string{sb.String()}, nil
								}
								if _, rhs, ok := strings.Cut(p.version, ".RHEL"); ok {
									var sb strings.Builder
									for _, r := range rhs {
										if !unicode.IsDigit(r) {
											break
										}
										if _, err := sb.WriteRune(r); err != nil {
											return nil, errors.Wrapf(err, "write rune %q", r)
										}
									}
									if sb.Len() < 1 {
										return nil, errors.Errorf("unexpected version format. expected: %q, actual: %q", ".*\\.RHEL<major>.*", p.version)
									}
									return []string{sb.String()}, nil
								}
							}
						}
						return []string{}, nil
					}
				}
			default:
				return vs, nil
			}
		}()
		if err != nil {
			return nil, errors.Wrapf(err, "%q detect major versions", root)
		}
		// A product without a major is dropped from the output. That is
		// expected for non-RHEL products (e.g. cpe:/a:redhat:satellite:6), but
		// a RHEL CPE that resolves to no major means the CPE format changed,
		// so fail loudly instead of silently losing every product that uses
		// it (as vex/v1 does).
		if len(majors) == 0 && (strings.HasPrefix(p.cpe, "cpe:/o:redhat:enterprise_linux:") || strings.HasPrefix(p.cpe, "cpe:/a:redhat:enterprise_linux:")) {
			return nil, errors.Errorf("no major version detected for RHEL CPE. product_id: %q, cpe: %q", root, p.cpe)
		}
		for _, v := range majors {
			p.major = v
			pm[root] = append(pm[root], *p)
		}
	}
	return pm, nil
}

func walkVulnerabilities(vulns []csaf.Vulnerability, pids []csaf.ProductID) (map[string]map[csaf.ProductID]assessment, map[string]vulnerabilityContentTypes.Content, error) {
	vassm := make(map[string]map[csaf.ProductID]assessment)
	vm := make(map[string]vulnerabilityContentTypes.Content)
	for _, v := range vulns {
		vassm[v.CVE] = make(map[csaf.ProductID]assessment)

		if err := func() error {
			if len(v.ProductStatus.FirstAffected) > 0 || len(v.ProductStatus.FirstFixed) > 0 || len(v.ProductStatus.LastAffected) > 0 || len(v.ProductStatus.Recommended) > 0 {
				return errors.Errorf("unexpected product_status method. expected: %q, actual: %+v", []string{"fixed", "known_affected", "known_not_affected", "under_investigation"}, v.ProductStatus)
			}

			for _, p := range v.ProductStatus.Fixed {
				base := vassm[v.CVE][p]
				base.Status = status{ProductStatus: "fixed"}
				vassm[v.CVE][p] = base
			}
			for _, p := range v.ProductStatus.KnownAffected {
				base := vassm[v.CVE][p]
				base.Status = status{ProductStatus: "affected"}
				vassm[v.CVE][p] = base
			}
			for _, p := range v.ProductStatus.KnownNotAffected {
				base := vassm[v.CVE][p]
				base.Status = status{ProductStatus: "unaffected"}
				vassm[v.CVE][p] = base
			}
			for _, p := range v.ProductStatus.UnderInvestigation {
				base := vassm[v.CVE][p]
				base.Status = status{
					ProductStatus:  "affected",
					AffectedStatus: "Under investigation",
				}
				vassm[v.CVE][p] = base
			}

			return nil
		}(); err != nil {
			return nil, nil, errors.Wrap(err, "walk product_status")
		}

		if err := func() error {
			for _, f := range v.Flags {
				for _, p := range func() []csaf.ProductID {
					if len(f.ProductIDs) > 0 {
						return f.ProductIDs
					}
					return pids
				}() {
					switch base := vassm[v.CVE][p]; base.Status.ProductStatus {
					case "unaffected":
						if base.Status.AffectedStatus != "" {
							return errors.Errorf("already set affected_status. cve: %s, product_id: %s", v.CVE, p)
						}
						base.Status.AffectedStatus = f.Label
						vassm[v.CVE][p] = base
					default:
						return errors.Errorf("%q is not set for %q", f.Label, base.Status.ProductStatus)
					}
				}
			}
			return nil
		}(); err != nil {
			return nil, nil, errors.Wrap(err, "walk flags")
		}

		if err := func() error {
			for _, r := range v.Remediations {
				for _, p := range func() []csaf.ProductID {
					if len(r.ProductIDs) > 0 {
						return r.ProductIDs
					}
					return pids
				}() {
					switch r.Category {
					case "mitigation":
						base := vassm[v.CVE][p]
						if base.Mitigation != "" {
							return errors.Errorf("already set mitigation. cve: %s, product_id: %s", v.CVE, p)
						}
						base.Mitigation = r.Details
						vassm[v.CVE][p] = base
					case "workaround":
						base := vassm[v.CVE][p]
						if base.Workaround != "" {
							return errors.Errorf("already set workaround. cve: %s, product_id: %s", v.CVE, p)
						}
						base.Workaround = r.Details
						vassm[v.CVE][p] = base
					case "no_fix_planned", "none_available":
						base := vassm[v.CVE][p]
						if base.Status.AffectedStatus != "" {
							return errors.Errorf("already set affected_status. cve: %s, product_id: %s", v.CVE, p)
						}
						base.Status.AffectedStatus = r.Details
						vassm[v.CVE][p] = base
					case "vendor_fix":
						base := vassm[v.CVE][p]
						if base.Advisory != "" {
							return errors.Errorf("already set advisory id. cve: %s, product_id: %s", v.CVE, p)
						}
						base.Advisory = strings.TrimPrefix(r.URL, "https://access.redhat.com/errata/")
						vassm[v.CVE][p] = base
					default:
						return errors.Errorf("unexpected remediation category. expected: %q, actual: %q", []string{"mitigation", "no_fix_planned", "none_available", "vendor_fix", "workaround"}, r.Category)
					}
				}
			}

			return nil
		}(); err != nil {
			return nil, nil, errors.Wrap(err, "walk remediations")
		}

		func() {
			for _, s := range v.Scores {
				for _, p := range s.Products {
					base := vassm[v.CVE][p]
					if s.CvssV2 != nil {
						base.Severity.Cvss2 = s.CvssV2.VectorString
					}
					if s.CvssV3 != nil {
						base.Severity.Cvss3 = s.CvssV3.VectorString
					}
					vassm[v.CVE][p] = base
				}
			}
		}()

		if err := func() error {
			for _, t := range v.Threats {
				for _, p := range func() []csaf.ProductID {
					if len(t.ProductIDs) > 0 {
						return t.ProductIDs
					}
					return pids
				}() {
					switch t.Category {
					case "exploit_status":
					case "impact":
						base := vassm[v.CVE][p]
						base.Severity.Impact = t.Details
						vassm[v.CVE][p] = base
					case "target_set":
					default:
						return errors.Errorf("unexpected threat category. expected: %q, actual: %q", []string{"exploit_status", "impact", "target_set"}, t.Category)
					}
				}
			}
			return nil
		}(); err != nil {
			return nil, nil, errors.Wrap(err, "walk threats")
		}

		vm[v.CVE] = vulnerabilityContentTypes.Content{
			ID:    vulnerabilityContentTypes.VulnerabilityID(v.CVE),
			Title: v.Title,
			Description: func() string {
				if i := slices.IndexFunc(v.Notes, func(e csaf.Note) bool {
					return e.Category == "description"
				}); i != -1 {
					return v.Notes[i].Text
				}
				return ""
			}(),
			CWE: func() []cweTypes.CWE {
				if v.CWE != nil {
					return []cweTypes.CWE{{
						Source: "secalert@redhat.com",
						CWE:    []string{v.CWE.ID},
					}}
				}
				return nil
			}(),
			References: func() []referenceTypes.Reference {
				rs := make([]referenceTypes.Reference, 0, len(v.References))
				for _, r := range v.References {
					rs = append(rs, referenceTypes.Reference{
						Source: "secalert@redhat.com",
						URL:    r.URL,
					})
				}
				return rs
			}(),
			Published: utiltime.Parse([]string{"2006-01-02T15:04:05-07:00"}, v.ReleaseDate),
		}
	}
	return vassm, vm, nil
}

func invertVassGroup(vassm map[string]map[csaf.ProductID]assessment, pm map[csaf.ProductID][]product) (map[string][]csaf.ProductID, error) {
	pidToVassGroup := make(map[csaf.ProductID]map[string]assessment)

	for cveID, assm := range vassm {
		for pid, a := range assm {
			if !slices.ContainsFunc(pm[pid], func(p product) bool { return len(p.arch) > 0 }) {
				// Ignore assessment with no arches because it is not included in detections.
				continue
			}

			vassGroup, found := pidToVassGroup[pid]
			if !found {
				vassGroup = make(map[string]assessment)
			}
			vassGroup[cveID] = a
			pidToVassGroup[pid] = vassGroup
		}
	}

	vassGroupToPids := make(map[string][]csaf.ProductID)

	for pid, vassGroup := range pidToVassGroup {
		bs, err := json.Marshal(vassGroup, json.Deterministic(true), json.OmitZeroStructFields(true))
		if err != nil {
			return nil, errors.Wrap(err, "json marshal")
		}
		vassGroupToPids[string(bs)] = append(vassGroupToPids[string(bs)], pid)
	}

	return vassGroupToPids, nil
}

func buildDataComponents(baseAdvisory advisoryContentTypes.Content, baseVulnerabilities map[string]vulnerabilityContentTypes.Content, pm map[csaf.ProductID][]product, vassGroupToPids map[string][]csaf.ProductID) ([]advisoryTypes.Advisory, []vulnerabilityTypes.Vulnerability, []detectionTypes.Detection, error) {
	adv := advisoryTypes.Advisory{
		Content: baseAdvisory,
	}
	var vs []vulnerabilityTypes.Vulnerability
	cm := make(map[string][]conditionTypes.Condition)

	for vassGroupString, pids := range vassGroupToPids {
		var vassGroup map[string]assessment
		if err := json.Unmarshal([]byte(vassGroupString), &vassGroup); err != nil {
			return nil, nil, nil, errors.Wrap(err, "json unmarshal")
		}

		for _, status := range func() []status {
			var ss []status
			for _, a := range vassGroup {
				if !slices.Contains(ss, a.Status) {
					ss = append(ss, a.Status)
				}
			}
			return ss
		}() {
			// To include major in the input of calculateTag(), summarize per major.
			// Including major is not mandatory, but it will be helpful when plain-old-grep'ping by tag string.
			pidsm := make(map[string][]csaf.ProductID)
			for _, pid := range pids {
				for _, p := range pm[pid] {
					if !slices.Contains(pidsm[p.major], pid) {
						pidsm[p.major] = append(pidsm[p.major], pid)
					}
				}
			}

			for major, pidsPerMajor := range pidsm {
				segment := segmentTypes.Segment{
					Ecosystem: ecosystemTypes.Ecosystem(fmt.Sprintf("%s:%s", ecosystemTypes.EcosystemTypeRedHat, major)),
					Tag:       calculateTag(major, pidsPerMajor, status),
				}

				adv.Segments = append(adv.Segments, segment)

				for cveID, a := range vassGroup {
					if a.Status != status {
						continue
					}
					base, found := baseVulnerabilities[cveID]
					if !found {
						return nil, nil, nil, errors.Errorf("no base vulnerability found for %s", cveID)
					}

					sevs, err := buildSeverities(a.Severity)
					if err != nil {
						return nil, nil, nil, errors.Wrap(err, "build severities")
					}
					base.Severity = sevs
					if a.Mitigation != "" {
						base.Mitigations = []remediationTypes.Remediation{{
							Source:      "secalert@redhat.com",
							Description: a.Mitigation,
						}}
					}
					if a.Workaround != "" {
						base.Workarounds = []remediationTypes.Remediation{{
							Source:      "secalert@redhat.com",
							Description: a.Workaround,
						}}
					}
					base.Sort()

					index := slices.IndexFunc(vs, func(v vulnerabilityTypes.Vulnerability) bool {
						return vulnerabilityContentTypes.Compare(v.Content, base) == 0
					})
					if index < 0 {
						vs = append(vs, vulnerabilityTypes.Vulnerability{
							Content:  base,
							Segments: []segmentTypes.Segment{segment},
						})
					} else {
						vs[index].Segments = append(vs[index].Segments, segment)
					}
				}

				criterias, err := buildCriterias(pidsPerMajor, status, pm)
				if err != nil {
					return nil, nil, nil, errors.Wrap(err, "build criterions")
				}
				if len(criterias) > 0 {
					cm[major] = append(cm[major], conditionTypes.Condition{
						Criteria: criteriaTypes.Criteria{
							Operator:  criteriaTypes.CriteriaOperatorTypeOR,
							Criterias: criterias,
						},
						Tag: segment.Tag,
					})
				}
			}
		}
	}

	ds := make([]detectionTypes.Detection, 0, len(cm))
	for major, conds := range cm {
		ds = append(ds, detectionTypes.Detection{
			Ecosystem:  ecosystemTypes.Ecosystem(fmt.Sprintf("%s:%s", ecosystemTypes.EcosystemTypeRedHat, major)),
			Conditions: conds,
		})
	}

	return []advisoryTypes.Advisory{adv}, vs, ds, nil
}

type productKey struct {
	major           string
	name            string
	version         string
	modularitylabel string
}

type productExtra struct {
	cpe          string
	arches       []string
	repositories []string
}

func buildCriterias(pids []csaf.ProductID, status status, pm map[csaf.ProductID][]product) ([]criteriaTypes.Criteria, error) {
	// Aggregate architectures by {productKey, cpe}
	pkm := make(map[productKey][]productExtra)
	for _, pid := range pids {
		for _, p := range pm[pid] {
			pk := productKey{
				major:           p.major,
				name:            p.name,
				version:         p.version,
				modularitylabel: p.modularitylabel,
			}

			index := slices.IndexFunc(pkm[pk], func(e productExtra) bool {
				return p.cpe == e.cpe
			})

			if index == -1 {
				pkm[pk] = append(pkm[pk], productExtra{
					cpe:          p.cpe,
					arches:       []string{p.arch},
					repositories: p.repositories,
				})
			} else {
				if !slices.Contains(pkm[pk][index].arches, p.arch) {
					pkm[pk][index].arches = append(pkm[pk][index].arches, p.arch)
				}
			}
		}
	}

	// Group criterions by cpe (each cpe has a fixed set of repositories)
	type cpeGroup struct {
		repositories []string
		criterions   []criterionTypes.Criterion
	}
	cpeGroups := make(map[string]*cpeGroup)
	for pk, extras := range pkm {
		for _, extra := range extras {
			slices.Sort(extra.arches)
			vcs, err := buildVersionCriterion(pk, extra, status)
			if err != nil {
				return nil, errors.Wrap(err, "build version criterion")
			}

			g, ok := cpeGroups[extra.cpe]
			if !ok {
				g = &cpeGroup{repositories: extra.repositories}
				cpeGroups[extra.cpe] = g
			}
			for _, vc := range vcs {
				c := criterionTypes.Criterion{
					Type:    criterionTypes.CriterionTypeVersion,
					Version: &vc,
				}
				// pm[pid] holds the product once per major it resolves to,
				// so a product of a cpe whose repositories span two majors
				// (e.g. RHSA-2022:1174) comes here twice under one cpe.
				// Record its unconverted criterion once.
				if vc.Affected != nil && vc.Affected.Type == rangeTypes.RangeTypeUnconverted && slices.ContainsFunc(g.criterions, func(e criterionTypes.Criterion) bool {
					return criterionTypes.Compare(e, c) == 0
				}) {
					continue
				}
				g.criterions = append(g.criterions, c)
			}
		}
	}

	cas := make([]criteriaTypes.Criteria, 0, len(cpeGroups))
	for _, g := range cpeGroups {
		if len(g.criterions) == 0 {
			continue
		}
		cas = append(cas, criteriaTypes.Criteria{
			Operator:     criteriaTypes.CriteriaOperatorTypeOR,
			Repositories: g.repositories,
			Criterions:   g.criterions,
		})
	}

	return cas, nil
}

func buildVersionCriterion(pk productKey, extra productExtra, status status) ([]vcTypes.Criterion, error) {
	switch status.ProductStatus {
	case "fixed":
		if pk.name == "" && pk.version == "" {
			return nil, nil
		}

		vcs := make([]vcTypes.Criterion, 0, 1)

		// "Has any binary RPM" — anything other than "src" counts. The "src"
		// element is the only non-binary marker in csaf data; arch-less
		// PURLs are rejected upstream as a hard error, so no empty-string
		// filter is needed below. Without this outer check, a pure ["src"]
		// product_versions list would emit a spurious empty binary
		// criterion.
		if slices.ContainsFunc(extra.arches, func(x string) bool { return x != "src" }) {
			vcs = append(vcs, vcTypes.Criterion{
				Vulnerable: true,
				FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
				Package: vcPackageTypes.Package{
					Type: vcPackageTypes.PackageTypeBinary,
					Binary: &vcBinaryPackageTypes.Package{
						Name: func() string {
							if pk.modularitylabel != "" {
								return fmt.Sprintf("%s::%s", pk.modularitylabel, pk.name)
							}
							return pk.name
						}(),
						Architectures: slices.DeleteFunc(slices.Clone(extra.arches), func(x string) bool { return x == "src" }),
					},
				},
				Affected: &affectedTypes.Affected{
					Type:  rangeTypes.RangeTypeRPM,
					Range: []rangeTypes.Range{{LessThan: pk.version}},
					Fixed: []string{pk.version},
				},
			})
		}

		// A product this cpe lists only as a source RPM, with no binary
		// RPM of the same name and version, cannot be converted into a
		// range: a source RPM is not what gets installed. Rather than drop
		// it, record the fix of the source package in an unconverted
		// criterion, which takes no part in detection. The advisory may
		// still list binary RPMs of other names built from it, which get
		// criteria of their own (e.g. python3-libvirt from libvirt-python
		// in RHSA-2023:5264); for some it lists none (e.g. SLOF and
		// seabios in the virt-devel module there).
		if !slices.ContainsFunc(extra.arches, func(x string) bool { return x != "src" }) {
			vcs = append(vcs, vcTypes.Criterion{
				Vulnerable: true,
				FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassFixed},
				Package: vcPackageTypes.Package{
					Type: vcPackageTypes.PackageTypeSource,
					Source: &vcSourcePackageTypes.Package{
						Name: func() string {
							if pk.modularitylabel != "" {
								return fmt.Sprintf("%s::%s", pk.modularitylabel, pk.name)
							}
							return pk.name
						}(),
					},
				},
				Affected: &affectedTypes.Affected{
					Type: rangeTypes.RangeTypeUnconverted,
					Published: &affectedTypes.Published{
						Fixed: pk.version,
					},
				},
			})
		}

		return vcs, nil
	case "affected":
		return nil, errors.Errorf("unexpected product_status. expected: %q, actual: %q", []string{"fixed", "unaffected"}, status.ProductStatus)
	case "unaffected":
		return nil, nil
	default:
		return nil, errors.Errorf("unexpected product_status. expected: %q, actual: %q", []string{"fixed", "unaffected"}, status.ProductStatus)
	}
}

func buildSeverities(sev severity) ([]severityTypes.Severity, error) {
	var ss []severityTypes.Severity
	if sev.Cvss2 != "" {
		v2, err := cvssV2Types.Parse(sev.Cvss2)
		if err != nil {
			return nil, errors.Wrapf(err, "parse cvss2")
		}
		ss = append(ss, severityTypes.Severity{
			Type:   severityTypes.SeverityTypeCVSSv2,
			Source: "secalert@redhat.com",
			CVSSv2: v2,
		})
	}
	if sev.Cvss3 != "" {
		switch {
		case strings.HasPrefix(sev.Cvss3, "CVSS:3.0"):
			v30, err := cvssV30Types.Parse(sev.Cvss3)
			if err != nil {
				return nil, errors.Wrap(err, "parse cvss3")
			}
			ss = append(ss, severityTypes.Severity{
				Type:    severityTypes.SeverityTypeCVSSv30,
				Source:  "secalert@redhat.com",
				CVSSv30: v30,
			})
		case strings.HasPrefix(sev.Cvss3, "CVSS:3.1"):
			v31, err := cvssV31Types.Parse(sev.Cvss3)
			if err != nil {
				return nil, errors.Wrap(err, "parse cvss3")
			}
			ss = append(ss, severityTypes.Severity{
				Type:    severityTypes.SeverityTypeCVSSv31,
				Source:  "secalert@redhat.com",
				CVSSv31: v31,
			})
		default:
			return nil, errors.Errorf("unexpected CVSSv3 string. expected: %q, actual: %q", "<score>/CVSS:3.[01]/<vector>", sev.Cvss3)
		}
	}
	if sev.Impact != "" {
		ss = append(ss, severityTypes.Severity{
			Type:   severityTypes.SeverityTypeVendor,
			Source: "secalert@redhat.com",
			Vendor: &sev.Impact,
		})
	}
	return ss, nil
}

func calculateTag(major string, pids []csaf.ProductID, status status) segmentTypes.DetectionTag {
	maxPid := func() []byte {
		if len(pids) == 0 {
			return nil
		}
		return []byte(slices.Max(pids))
	}()
	h := fnv.New64()
	h.Write(maxPid)
	dst := make([]byte, 18)
	hashed := h.Sum(nil)
	hex.Encode(dst, hashed[:4])
	dst[8] = '-'
	hex.Encode(dst[9:13], hashed[4:6])
	dst[13] = '-'
	hex.Encode(dst[14:], hashed[6:])

	return segmentTypes.DetectionTag(fmt.Sprintf("%s-%s-%s-%s", major, status.ProductStatus, status.AffectedStatus, dst))
}
