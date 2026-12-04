package v1

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pkg/errors"

	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	rangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	vcPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
)

// A CVE is often fixed in several minor releases of a major: in the z-stream
// of the minor current at the time, in the extended streams (EUS, AUS, E4S,
// TUS) of older minors, and once more in the next minor. Every fix is written
// into redhat:<major> with the range (-inf, fixed), so a build that already
// has its own minor's fix is still below another minor's fixed version and is
// reported through it: e.g. curl 7.76.1-40.el9_8.9 has the fix of
// CVE-2026-11856 from RHSA-2026:80511 (40.el9_8.8), and is below 44.el9_9.1
// of RHSA-2026:100686.
//
// excludeOwnFixes takes such builds out of the other minors' ranges, per CVE
// (a file has one), package and architecture:
//
//   - A build tells its minor release by its release. The binary packages of
//     the kernel source packages (kernelSRPMs) are numbered by minor in the
//     first component, e.g. 611 in 5.14.0-611.49.1.el9_7, so all builds of
//     minor N lie in [E:V-N, E:V-(N+1)). Any other package carries the minor
//     in the dist tag of its z-stream builds, e.g. el9_8 in 7.76.1-40.el9_8.8,
//     and the later builds of minor N made from the same release B lie in
//     [E:V-B.elM_N, E:V-B.elM_(N+1)).
//   - The own fix F_N of minor N is the greatest fixed version of the package
//     on the architecture among the fixes of minor N, in any stream: the data
//     vuls reads for RHEL keeps the main stream alone, so they are taken here.
//   - Its hole is [F_N, E:V-(N+1).elM) for a kernel build and
//     [F_N, E:V-B.elM_(N+1)) for any other, E, V and B taken from F_N. It holds
//     later builds of minor N only, which have the fix. Its end carries .elM:
//     the rpm comparison vuls uses for redhat and centos refuses a version
//     without it against one with it, and skips a range it cannot compare.
//   - A criterion fixed at f gets the holes that start below f taken out of
//     (-inf, f). Holes touching each other are merged, and one reaching f ends
//     the range at its start.
//
// Nothing is taken out where the data gives no own fix: a GA build (el9, with
// no minor), a modular package, a version vuls does not compare with the
// major's (e.g. one of another .el major), and the builds of a minor made from
// another version or release than its own fix (e.g. firefox moving to the next
// ESR) stay as they are. The conditions are one per assessment of the CVE
// already, so the holes go into them in place, with no tag of their own.

// kernelSRPMs are the source packages whose binary packages are numbered by
// minor in the first component of their release. kernel-rt is a source package
// of its own on RHEL 8 and 9.0-9.2, numbered like the kernel of the same minor
// (e.g. 4.18.0-553.5.1.rt7.346.el8_10).
var kernelSRPMs = []string{"kernel", "kernel-rt"}

// zstreamRelease matches the release of a z-stream build: the release B it is
// made from, the major M and the minor N of el<M>_<N>, and what follows, e.g.
// 40, 9, 8 and .8 in 40.el9_8.8.
var zstreamRelease = regexp.MustCompile(`^(.+)\.el([0-9]+)_([0-9]+)(\..*)?$`)

// families are the families vuls compares the versions of redhat:<major> by:
// redhat for a RHEL host, centos for a CentOS one.
var families = []ecosystemTypes.Ecosystem{ecosystemTypes.EcosystemTypeRedHat, ecosystemTypes.EcosystemTypeCentOS}

// compareVersions compares v1 and v2 as vuls does for every family of
// families. An error is a pair vuls does not compare for one of them.
func compareVersions(v1, v2 string) (int, error) {
	var n int
	for _, f := range families {
		m, err := rangeTypes.RangeTypeRPM.CompareVersions(f, v1, v2)
		if err != nil {
			return 0, errors.Wrapf(err, "compare versions. family: %s", f)
		}
		n = m
	}
	return n, nil
}

// ofMajor reports whether vuls compares v with the versions of the major: its
// rpm comparison refuses a version of another .el major, and a modular version
// against a non-modular one. Holes are made of such versions only, and put in
// the ranges of such versions only, so that the versions compared below always
// compare; an error is no more than a version of another kind here.
func ofMajor(v, major string) bool {
	_, err := compareVersions(v, fmt.Sprintf("0:0-0.el%s", major))
	return err == nil
}

// evr is a version as a criterion has it: <epoch>:<version>-<release>.
type evr struct {
	epoch   string
	version string
	release string
}

func parseEVR(s string) (evr, bool) {
	e, vr, ok := strings.Cut(s, ":")
	if !ok || e == "" {
		return evr{}, false
	}
	v, r, ok := strings.Cut(vr, "-")
	if !ok || v == "" || r == "" {
		return evr{}, false
	}
	return evr{epoch: e, version: v, release: r}, true
}

func (v evr) String() string {
	return fmt.Sprintf("%s:%s-%s", v.epoch, v.version, v.release)
}

// hole is [from, to): builds of a minor release that have its own fix.
type hole struct {
	from string
	to   string
}

// lineage returns the minor release of a fixed build of the major, and the
// hole of the minor's builds from it on (see above). kernel tells whether it
// is a kernel build. A release that names no minor gives false.
func lineage(kernel bool, major string, v evr) (int, hole, bool) {
	if kernel {
		s, _, _ := strings.Cut(v.release, ".")
		if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
			return 0, hole{}, false
		}
		// Only digits are left, so an error is an overflow, which no release
		// number reaches: such a release names no minor, like a non-numeric one.
		n, err := strconv.Atoi(s)
		if err != nil {
			return 0, hole{}, false
		}
		return n, hole{from: v.String(), to: fmt.Sprintf("%s:%s-%d.el%s", v.epoch, v.version, n+1, major)}, true
	}

	m := zstreamRelease.FindStringSubmatch(v.release)
	if m == nil || m[2] != major {
		return 0, hole{}, false
	}
	// m[3] is digits, so an error is an overflow, as above.
	n, err := strconv.Atoi(m[3])
	if err != nil {
		return 0, hole{}, false
	}
	return n, hole{from: v.String(), to: fmt.Sprintf("%s:%s-%s.el%s_%d", v.epoch, v.version, m[1], major, n+1)}, true
}

// fixOf returns the package, the architectures and the fixed version of a
// criterion of a fixed binary package with the range (-inf, fixed), for a
// non-modular version vuls compares with the major's; false for any other.
func fixOf(cn criterionTypes.Criterion, major string) (string, []string, evr, bool) {
	if cn.Type != criterionTypes.CriterionTypeVersion || cn.Version == nil {
		return "", nil, evr{}, false
	}
	vc := cn.Version
	if !vc.Vulnerable || vc.FixStatus == nil || vc.FixStatus.Class != fixstatusTypes.ClassFixed ||
		vc.Package.Type != vcPackageTypes.PackageTypeBinary || vc.Package.Binary == nil ||
		vc.Affected == nil || vc.Affected.Type != rangeTypes.RangeTypeRPM || len(vc.Affected.Fixed) != 1 {
		return "", nil, evr{}, false
	}
	f := vc.Affected.Fixed[0]
	// a modular package is named <module>:<stream>::<name>
	if !slices.Equal(vc.Affected.Range, []rangeTypes.Range{{LessThan: f}}) || strings.Contains(vc.Package.Binary.Name, "::") || !ofMajor(f, major) {
		return "", nil, evr{}, false
	}
	v, ok := parseEVR(f)
	if !ok {
		return "", nil, evr{}, false
	}
	return vc.Package.Binary.Name, vc.Package.Binary.Architectures, v, true
}

// fixKey names a package on an architecture, and whether its builds are
// kernel builds.
type fixKey struct {
	kernel bool
	name   string
	arch   string
}

// excludeOwnFixes takes the builds that have their own minor's fix out of the
// ranges of the other minors' fixes, in the conditions of redhat:<major> of a
// CVE (see above). kernels are the releases of the kernel source packages
// among the CVE's fixes of the major.
func excludeOwnFixes(major string, conds []conditionTypes.Condition, kernels []string) error {
	// in the order of the tags, so that what fails first does not depend on
	// the order the conditions were built in
	is := make([]int, 0, len(conds))
	for i := range conds {
		is = append(is, i)
	}
	slices.SortFunc(is, func(i, j int) int { return cmp.Compare(conds[i].Tag, conds[j].Tag) })

	owns := make(map[fixKey]map[int]hole)
	for _, i := range is {
		if err := walkCriterions(conds[i].Criteria, func(cn criterionTypes.Criterion) error {
			name, archs, v, ok := fixOf(cn, major)
			if !ok {
				return nil
			}
			kernel := slices.Contains(kernels, v.release)
			n, h, ok := lineage(kernel, major, v)
			if !ok {
				return nil
			}
			for _, a := range archs {
				k := fixKey{kernel: kernel, name: name, arch: a}
				if owns[k] == nil {
					owns[k] = make(map[int]hole)
				}
				o, ok := owns[k][n]
				if !ok {
					owns[k][n] = h
					continue
				}
				c, err := compareVersions(h.from, o.from)
				if err != nil {
					return errors.Wrapf(err, "compare fixes of %s.%s", name, a)
				}
				// the greatest, and of equal ones the greatest string, so that
				// the result does not depend on the order of the conditions
				if c > 0 || c == 0 && h.from > o.from {
					owns[k][n] = h
				}
			}
			return nil
		}); err != nil {
			return errors.Wrapf(err, "find own fixes in %s", conds[i].Tag)
		}
	}

	for _, i := range is {
		ca, err := punchCriteria(conds[i].Criteria, func(cn criterionTypes.Criterion) ([]criterionTypes.Criterion, error) {
			name, archs, v, ok := fixOf(cn, major)
			if !ok {
				return []criterionTypes.Criterion{cn}, nil
			}
			kernel := slices.Contains(kernels, v.release)
			f := v.String()

			// the holes differ by architecture where a minor lacks a fix for one
			type split struct {
				holes  []hole
				arches []string
			}
			var splits []split
			for _, a := range archs {
				hs, err := holesBelow(owns[fixKey{kernel: kernel, name: name, arch: a}], f)
				if err != nil {
					return nil, errors.Wrapf(err, "take holes of %s.%s fixed at %s", name, a, f)
				}
				j := slices.IndexFunc(splits, func(s split) bool { return slices.Equal(s.holes, hs) })
				if j < 0 {
					splits = append(splits, split{holes: hs})
					j = len(splits) - 1
				}
				splits[j].arches = append(splits[j].arches, a)
			}
			if !slices.ContainsFunc(splits, func(s split) bool { return len(s.holes) > 0 }) {
				return []criterionTypes.Criterion{cn}, nil
			}

			cns := make([]criterionTypes.Criterion, 0, len(splits))
			for _, s := range splits {
				vc := *cn.Version
				b := *cn.Version.Package.Binary
				b.Architectures = s.arches
				vc.Package.Binary = &b
				vc.Affected = &affectedTypes.Affected{
					Type:  cn.Version.Affected.Type,
					Range: rangesBelow(f, s.holes),
					Fixed: []string{f},
				}
				c := cn
				c.Version = &vc
				cns = append(cns, c)
			}
			return cns, nil
		})
		if err != nil {
			return errors.Wrapf(err, "punch holes in %s", conds[i].Tag)
		}
		conds[i].Criteria = ca
	}

	return nil
}

// holesBelow returns, of the holes of a package on an architecture by minor,
// those that start below f, in ascending order. Those touching each other are
// merged, and one reaching f is cut at f.
func holesBelow(holes map[int]hole, f string) ([]hole, error) {
	hs := make([]hole, 0, len(holes))
	for _, n := range slices.Sorted(maps.Keys(holes)) {
		h := holes[n]
		c, err := compareVersions(h.from, f)
		if err != nil {
			return nil, errors.Wrapf(err, "compare the hole of minor %d with the fixed version", n)
		}
		// f's own minor, or a minor whose builds from its fix on are above f
		if c >= 0 {
			continue
		}
		c, err = compareVersions(h.to, f)
		if err != nil {
			return nil, errors.Wrapf(err, "compare the hole of minor %d with the fixed version", n)
		}
		if c >= 0 {
			h.to = f
		}
		hs = append(hs, h)
	}

	// The minors' holes need not ascend with the minors: a minor may be made
	// from a lower release than an older one.
	var serr error
	slices.SortFunc(hs, func(x, y hole) int {
		c, err := compareVersions(x.from, y.from)
		if err != nil && serr == nil {
			serr = err
		}
		return c
	})
	if serr != nil {
		return nil, errors.Wrap(serr, "sort holes")
	}

	merged := make([]hole, 0, len(hs))
	for _, h := range hs {
		if len(merged) > 0 {
			last := &merged[len(merged)-1]
			c, err := compareVersions(h.from, last.to)
			if err != nil {
				return nil, errors.Wrap(err, "compare holes")
			}
			if c <= 0 {
				c, err := compareVersions(h.to, last.to)
				if err != nil {
					return nil, errors.Wrap(err, "compare holes")
				}
				if c > 0 {
					last.to = h.to
				}
				continue
			}
		}
		merged = append(merged, h)
	}
	return merged, nil
}

// rangesBelow returns (-inf, f) without the holes, which are in ascending
// order, apart and below f.
func rangesBelow(f string, hs []hole) []rangeTypes.Range {
	if len(hs) == 0 {
		return []rangeTypes.Range{{LessThan: f}}
	}
	rs := make([]rangeTypes.Range, 0, len(hs)+1)
	rs = append(rs, rangeTypes.Range{LessThan: hs[0].from})
	for i := 1; i < len(hs); i++ {
		rs = append(rs, rangeTypes.Range{GreaterEqual: hs[i-1].to, LessThan: hs[i].from})
	}
	if to := hs[len(hs)-1].to; to != f {
		rs = append(rs, rangeTypes.Range{GreaterEqual: to, LessThan: f})
	}
	return rs
}

// walkCriterions calls fn with each criterion of ca and of its criterias.
func walkCriterions(ca criteriaTypes.Criteria, fn func(criterionTypes.Criterion) error) error {
	for _, cn := range ca.Criterions {
		if err := fn(cn); err != nil {
			return errors.Wrap(err, "walk criterion")
		}
	}
	for _, sub := range ca.Criterias {
		if err := walkCriterions(sub, fn); err != nil {
			return errors.Wrap(err, "walk criteria")
		}
	}
	return nil
}

// punchCriteria returns a copy of ca with each criterion replaced by what fn
// returns for it.
func punchCriteria(ca criteriaTypes.Criteria, fn func(criterionTypes.Criterion) ([]criterionTypes.Criterion, error)) (criteriaTypes.Criteria, error) {
	c := criteriaTypes.Criteria{
		Operator:     ca.Operator,
		Repositories: slices.Clone(ca.Repositories),
	}
	if len(ca.Criterias) > 0 {
		c.Criterias = make([]criteriaTypes.Criteria, 0, len(ca.Criterias))
		for _, sub := range ca.Criterias {
			s, err := punchCriteria(sub, fn)
			if err != nil {
				return criteriaTypes.Criteria{}, errors.Wrap(err, "punch holes in criteria")
			}
			c.Criterias = append(c.Criterias, s)
		}
	}
	if len(ca.Criterions) > 0 {
		c.Criterions = make([]criterionTypes.Criterion, 0, len(ca.Criterions))
		for _, cn := range ca.Criterions {
			cns, err := fn(cn)
			if err != nil {
				return criteriaTypes.Criteria{}, errors.Wrap(err, "punch holes in criterion")
			}
			c.Criterions = append(c.Criterions, cns...)
		}
	}
	return c, nil
}

// kernelReleases returns the releases of the kernel source packages among the
// products of the assessments.
func kernelReleases(apm map[assessment]productsWithMaxPid) []string {
	var rs []string
	for _, pmax := range apm {
		for _, p2s := range pmax.p2sm {
			for _, p2 := range p2s {
				if !slices.Contains(kernelSRPMs, p2.name) || p2.modularitylabel != "" || !slices.Contains(p2.archs, "src") {
					continue
				}
				v, ok := parseEVR(p2.version)
				if !ok || slices.Contains(rs, v.release) {
					continue
				}
				rs = append(rs, v.release)
			}
		}
	}
	return rs
}
