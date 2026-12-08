// Package rhelminor takes out of the errata of a RHEL-family distribution
// the builds of a minor release that already have their own minor's fix.
//
// All advisories of a major are written into one ecosystem with the range
// (-inf, fixed). A CVE is often fixed in more than one minor release: by an
// update of the minor current at the time, and again by an advisory of the
// next minor. A build that has its own minor's fix is then still below the
// other minor's fixed version, and is reported through it: e.g. curl
// 7.76.1-40.el9_8.9, which has the fix of 7.76.1-40.el9_8.8, through an
// advisory of 9.9 fixed at 7.76.1-44.el9_9.1.
//
// [Index.ExcludeOwnFixes] takes those builds out, per CVE, package and
// architecture:
//
//   - A build tells its minor release by its release. A kernel build (see
//     Build.Kernel) is numbered by minor in the first component (9.6: 570,
//     9.7: 611, 9.8: 687, 9.9: 741), so all builds of minor N lie in
//     [E:V-N, E:V-(N+1)). Any other package carries the minor in the dist tag
//     of its updates, e.g. el9_8 in 7.76.1-40.el9_8.8, and the later builds of
//     minor N made from the same release B lie in
//     [E:V-B.elM_N, E:V-B.elM_(N+1)).
//   - The own fix F_N of minor N is the greatest fixed version of the package
//     on the architecture among the advisories of minor N listing the CVE.
//     The fixes of kernel builds and of other builds are kept apart, as they
//     are numbered differently.
//   - Its hole is [F_N, E:V-(N+1)) for a kernel build and
//     [F_N, E:V-B.elM_(N+1)) for any other, E, V and B taken from F_N (bpftool
//     has a version of its own). It holds later builds of minor N only, which
//     have the fix. A release with letters after the dist tag, as a rebuild
//     marks its own changes (e.g. 104.el9_8.1.rocky.0.1), puts the updates of
//     the minor with numbers there (104.el9_8.2) in the hole too, as rpm sorts
//     numbers above letters: those are later updates of the same release,
//     which have the fix as well.
//   - In an advisory listing the CVE, a package fixed at f on the architecture
//     gets every hole that starts below f taken out of (-inf, f): those of the
//     older minors, and of a newer one made from a lower release (e.g. lrzsz
//     0.12.20-68.el10_3 after 0.12.20-69.el10_2). Holes touching each other
//     are merged, and one reaching f ends the range at its start.
//
// Where a minor has no advisory listing the CVE, its advisories lack the
// package or the architecture, or a build's release names no minor (a GA
// build, el9), there is no fix to go by and nothing is taken out for it.
//
// The holes differ by CVE, while a condition applies to every CVE of the
// advisory that carries its segment. So the CVEs with holes are grouped by
// their holes, each group gets a copy of the advisory's condition with the
// holes taken out of its packages and a tag naming the releases of the fixes
// (see kernelTagPrefix and tagPrefix), and its CVEs carry the tag in place of
// the untagged segment. A CVE without holes keeps the untagged condition.
//
// Which binary packages of an advisory are kernel builds, and which to leave
// out (a module's, a SIG's), is for the caller to tell, from what its data
// says about them.
package rhelminor

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	rpm "github.com/knqyf263/go-rpm-version"
	"github.com/pkg/errors"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	detectionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection"
	conditionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	rangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	binaryPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package/binary"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	"github.com/MaineK00n/vuls-data-update/pkg/extract/util"
)

// kernelTagPrefix prefixes the tag of a condition whose holes are all of
// kernel builds of older minors. The releases of the fixes taken out follow,
// in ascending order, e.g.
// "kernel-fixed-in-older-minor:611.54.1.el9_7,687.59.1.el9_8". Where two
// groups of an advisory would get the same tag, "#<n>" is appended to each.
const kernelTagPrefix = "kernel-fixed-in-older-minor:"

// tagPrefix prefixes the tag of a condition with any other hole, in the same
// way, e.g. "fixed-in-own-minor:40.el9_8.8".
const tagPrefix = "fixed-in-own-minor:"

// zstreamRelease matches the release of an update: the release B it is made
// from, the major M and the minor N of el<M>_<N>, and what follows, e.g. 40,
// 9, 8 and .8 in 40.el9_8.8.
var zstreamRelease = regexp.MustCompile(`^(.+)\.el([0-9]+)_([0-9]+)(\..*)?$`)

// Advisory is the builds and the CVEs of an advisory written to Path, in
// Ecosystem.
type Advisory struct {
	ID        string
	Path      string
	Ecosystem ecosystemTypes.Ecosystem
	Raws      []string
	CVEs      []vulnerabilityContentTypes.VulnerabilityID
	Builds    []Build
}

// Build is a binary package of an advisory, with the version its criterion is
// fixed at.
type Build struct {
	Name    string
	Arch    string
	Epoch   string
	Version string
	Release string
	// Kernel tells a binary package of a kernel source package, numbered by
	// minor in the first component of its release.
	Kernel bool

	// minor and end are those of the build's minor release (see lineage), and
	// ok tells whether its release names one.
	minor int
	end   string
	ok    bool
}

// fixed returns the version as the criterion has it.
func (b Build) fixed() string {
	return fmt.Sprintf("%s:%s-%s", b.Epoch, b.Version, b.Release)
}

// Index keeps the builds and the CVEs of the advisories written, so that only
// the advisories to change are read back.
type Index struct {
	advisories []Advisory
}

// hole is [from, to): builds of a minor that have the minor's own fix, or of
// several minors once holes touching each other are merged.
type hole struct {
	from string
	to   string
}

// fix is an own fix a hole is made of: its release, and whether it is a
// kernel build of an older minor than the build whose range it goes into.
type fix struct {
	release     string
	kernelOlder bool
}

func compareFix(x, y fix) int {
	return cmp.Or(
		rpm.NewVersion(x.release).Compare(rpm.NewVersion(y.release)),
		cmp.Compare(x.release, y.release),
		func() int {
			switch {
			case x.kernelOlder == y.kernelOlder:
				return 0
			case !x.kernelOlder:
				return -1
			default:
				return +1
			}
		}(),
	)
}

// criterionKey names a package on an architecture in a criterion.
type criterionKey struct {
	name  string
	arch  string
	fixed string
}

func compareCriterionKey(x, y criterionKey) int {
	return cmp.Or(
		cmp.Compare(x.name, y.name),
		cmp.Compare(x.arch, y.arch),
		cmp.Compare(x.fixed, y.fixed),
	)
}

// holeGroup is the CVEs of an advisory with the same holes.
type holeGroup struct {
	tag   segmentTypes.DetectionTag
	holes map[criterionKey][]hole
	fixes []fix
	cves  []vulnerabilityContentTypes.VulnerabilityID
	raws  []string
}

// Add records the builds and the CVEs of an advisory written to a.Path. An
// advisory without builds or CVEs is left out.
func (x *Index) Add(a Advisory) {
	var builds []Build
	for _, b := range a.Builds {
		b.minor, b.end, b.ok = lineage(b)
		if !slices.Contains(builds, b) {
			builds = append(builds, b)
		}
	}
	if len(builds) == 0 {
		return
	}

	var cves []vulnerabilityContentTypes.VulnerabilityID
	for _, c := range a.CVEs {
		if !slices.Contains(cves, c) {
			cves = append(cves, c)
		}
	}
	if len(cves) == 0 {
		return
	}

	a.CVEs = cves
	a.Builds = builds
	x.advisories = append(x.advisories, a)
}

// lineage returns the minor release of a build, and the end of the hole of
// the minor's builds from it on (see the package documentation). A release
// that names no minor gives false.
func lineage(b Build) (int, string, bool) {
	if b.Kernel {
		n, ok := minorOf(b.Release)
		if !ok {
			return 0, "", false
		}
		return n, fmt.Sprintf("%s:%s-%d", b.Epoch, b.Version, n+1), true
	}

	m := zstreamRelease.FindStringSubmatch(b.Release)
	if m == nil {
		return 0, "", false
	}
	// m[3] is digits, so an error is an overflow, which no minor reaches: such
	// a release names no minor, like one without a dist tag.
	n, err := strconv.Atoi(m[3])
	if err != nil {
		return 0, "", false
	}
	return n, fmt.Sprintf("%s:%s-%s.el%s_%d", b.Epoch, b.Version, m[1], m[2], n+1), true
}

// minorOf returns the number of the minor release a kernel build belongs to:
// the first dot-separated component of its release, e.g. 687 for
// 687.59.1.el9_8. A release whose first component is not all digits gives
// false.
func minorOf(release string) (int, bool) {
	s, _, _ := strings.Cut(release, ".")
	if s == "" || strings.ContainsFunc(s, func(r rune) bool { return r < '0' || r > '9' }) {
		return 0, false
	}
	// Only digits are left, so an error is an overflow, which no release
	// number reaches: such a release is left untouched like a non-numeric one.
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return n, true
}

// ExcludeOwnFixes takes the builds that have their own minor's fix out of the
// other minors' ranges in the advisories written (see the package
// documentation).
func (x *Index) ExcludeOwnFixes() error {
	type ownKey struct {
		ecosystem ecosystemTypes.Ecosystem
		cve       vulnerabilityContentTypes.VulnerabilityID
		name      string
		arch      string
		kernel    bool
	}
	type ownFix struct {
		build Build
		raws  []string
	}

	// the fixes per minor, and the raws of the advisories they are taken from
	owns := make(map[ownKey]map[int]*ownFix)
	for _, a := range x.advisories {
		for _, c := range a.CVEs {
			for _, b := range a.Builds {
				if !b.ok {
					continue
				}
				k := ownKey{ecosystem: a.Ecosystem, cve: c, name: b.Name, arch: b.Arch, kernel: b.Kernel}
				if owns[k] == nil {
					owns[k] = make(map[int]*ownFix)
				}
				o, ok := owns[k][b.minor]
				if !ok {
					owns[k][b.minor] = &ownFix{build: b, raws: slices.Clone(a.Raws)}
					continue
				}
				if rpm.NewVersion(b.fixed()).Compare(rpm.NewVersion(o.build.fixed())) > 0 {
					o.build = b
				}
				o.raws = append(o.raws, a.Raws...)
			}
		}
	}

	plans := make(map[string]map[ecosystemTypes.Ecosystem][]*holeGroup)
	for _, a := range x.advisories {
		// the family vuls compares the versions of the ecosystem with, e.g.
		// rocky for rocky:9
		family, _, _ := strings.Cut(string(a.Ecosystem), ":")
		groups := make(map[string]*holeGroup)
		for _, c := range a.CVEs {
			holes := make(map[criterionKey][]hole)
			var fixes []fix
			var raws []string
			for _, b := range a.Builds {
				k := criterionKey{name: b.Name, arch: b.Arch, fixed: b.fixed()}
				fs := owns[ownKey{ecosystem: a.Ecosystem, cve: c, name: b.Name, arch: b.Arch, kernel: b.Kernel}]
				var hs []hole
				for _, n := range slices.Sorted(maps.Keys(fs)) {
					o := fs[n]
					below, err := rangeTypes.RangeTypeRPM.CompareVersions(ecosystemTypes.Ecosystem(family), o.build.fixed(), k.fixed)
					if err != nil {
						return errors.Wrapf(err, "compare an own fix with the fixed version. advisory: %s, ecosystem: %s, cve: %s, package: %s.%s", a.ID, a.Ecosystem, c, k.name, k.arch)
					}
					// b's own minor, or a minor whose builds from its fix on
					// are above b
					if below >= 0 {
						continue
					}
					hs = append(hs, hole{from: o.build.fixed(), to: o.build.end})
					fixes = append(fixes, fix{release: o.build.Release, kernelOlder: b.Kernel && b.ok && n < b.minor})
					raws = append(raws, o.raws...)
				}
				if len(hs) == 0 {
					continue
				}

				merged, err := mergeHoles(ecosystemTypes.Ecosystem(family), hs)
				if err != nil {
					return errors.Wrapf(err, "merge holes. advisory: %s, ecosystem: %s, cve: %s, package: %s.%s", a.ID, a.Ecosystem, c, k.name, k.arch)
				}
				if err := checkHoles(ecosystemTypes.Ecosystem(family), k.fixed, merged); err != nil {
					return errors.Wrapf(err, "check holes. advisory: %s, ecosystem: %s, cve: %s, package: %s.%s", a.ID, a.Ecosystem, c, k.name, k.arch)
				}
				holes[k] = merged
			}
			if len(holes) == 0 {
				continue
			}

			slices.SortFunc(fixes, compareFix)
			fixes = slices.Compact(fixes)
			key := holesKey(holes, fixes)
			g, ok := groups[key]
			if !ok {
				g = &holeGroup{holes: holes, fixes: fixes}
				groups[key] = g
			}
			g.cves = append(g.cves, c)
			g.raws = append(g.raws, raws...)
		}
		if len(groups) == 0 {
			continue
		}

		if plans[a.Path] == nil {
			plans[a.Path] = make(map[ecosystemTypes.Ecosystem][]*holeGroup)
		}
		if _, ok := plans[a.Path][a.Ecosystem]; ok {
			return errors.Errorf("unexpected advisory listed twice in an ecosystem. advisory: %s, ecosystem: %s", a.ID, a.Ecosystem)
		}
		plans[a.Path][a.Ecosystem] = tagHoleGroups(groups)
	}

	for _, p := range slices.Sorted(maps.Keys(plans)) {
		if err := punchHoles(p, plans[p]); err != nil {
			return errors.Wrapf(err, "punch holes in %s", p)
		}
	}
	return nil
}

// mergeHoles returns the holes in ascending order, those touching or
// overlapping each other merged. The holes of the minors need not ascend with
// the minors: a minor may be made from a lower release than an older one.
func mergeHoles(family ecosystemTypes.Ecosystem, holes []hole) ([]hole, error) {
	hs := slices.Clone(holes)
	var serr error
	slices.SortFunc(hs, func(x, y hole) int {
		n, err := rangeTypes.RangeTypeRPM.CompareVersions(family, x.from, y.from)
		if err != nil && serr == nil {
			serr = err
		}
		return n
	})
	if serr != nil {
		return nil, errors.Wrapf(serr, "compare versions. family: %s", family)
	}

	merged := make([]hole, 0, len(hs))
	for _, h := range hs {
		if len(merged) > 0 {
			last := &merged[len(merged)-1]
			n, err := rangeTypes.RangeTypeRPM.CompareVersions(family, h.from, last.to)
			if err != nil {
				return nil, errors.Wrapf(err, "compare versions. family: %s", family)
			}
			if n <= 0 {
				n, err := rangeTypes.RangeTypeRPM.CompareVersions(family, h.to, last.to)
				if err != nil {
					return nil, errors.Wrapf(err, "compare versions. family: %s", family)
				}
				if n > 0 {
					last.to = h.to
				}
				continue
			}
		}
		merged = append(merged, h)
	}
	return merged, nil
}

// checkHoles checks that the holes, merged and in ascending order, lie inside
// (-inf, fixed) and leave something between each other, so that the ranges
// around them are well ordered; the last may end at fixed. A hole that starts
// below fixed ends at fixed at the latest for a release of RHEL or a rebuild
// of it: it holds later builds of another minor or release only. It compares
// the versions as vuls does for family: vuls skips a range with an endpoint it
// cannot compare with the installed version (e.g. one with .cloud against one
// without, for rocky), so versions it cannot compare with each other are an
// error too.
func checkHoles(family ecosystemTypes.Ecosystem, fixed string, holes []hole) error {
	vs := make([]string, 0, 2*len(holes)+1)
	for _, h := range holes {
		vs = append(vs, h.from, h.to)
	}
	vs = append(vs, fixed)
	for i := 1; i < len(vs); i++ {
		n, err := rangeTypes.RangeTypeRPM.CompareVersions(family, vs[i-1], vs[i])
		if err != nil {
			return errors.Wrapf(err, "compare versions. family: %s", family)
		}
		if n > 0 || n == 0 && i < len(vs)-1 {
			return errors.Errorf("unexpected order of versions. expected: %q, actual: %q", "ascending, the last hole ending at the fixed version at the latest", vs)
		}
	}
	return nil
}

// holesKey returns a string identifying the holes of a CVE in an advisory and
// the fixes they are made of.
func holesKey(holes map[criterionKey][]hole, fixes []fix) string {
	var b strings.Builder
	for _, k := range slices.SortedFunc(maps.Keys(holes), compareCriterionKey) {
		fmt.Fprintf(&b, "%s\x00%s\x00%s", k.name, k.arch, k.fixed)
		for _, h := range holes[k] {
			fmt.Fprintf(&b, "\x00%s\x00%s", h.from, h.to)
		}
		b.WriteByte('\n')
	}
	for _, f := range fixes {
		fmt.Fprintf(&b, "%s\x00%t\n", f.release, f.kernelOlder)
	}
	return b.String()
}

// tagHoleGroups names the groups of an advisory: kernelTagPrefix where every
// fix is of a kernel build of an older minor, tagPrefix otherwise, and the
// releases of the fixes taken out, with "#<n>" appended in the order of
// their keys (holes and fixes) where groups would share a name. The groups
// are returned in the order of their names, so that what fails first does
// not depend on map order.
func tagHoleGroups(groups map[string]*holeGroup) []*holeGroup {
	byTag := make(map[string][]string)
	for key, g := range groups {
		prefix := kernelTagPrefix
		rs := make([]string, 0, len(g.fixes))
		for _, f := range g.fixes {
			if !f.kernelOlder {
				prefix = tagPrefix
			}
			rs = append(rs, f.release)
		}
		tag := fmt.Sprintf("%s%s", prefix, strings.Join(slices.Compact(rs), ","))
		byTag[tag] = append(byTag[tag], key)
	}

	gs := make([]*holeGroup, 0, len(groups))
	for _, tag := range slices.Sorted(maps.Keys(byTag)) {
		keys := byTag[tag]
		if len(keys) == 1 {
			groups[keys[0]].tag = segmentTypes.DetectionTag(tag)
			gs = append(gs, groups[keys[0]])
			continue
		}
		slices.Sort(keys)
		for i, key := range keys {
			groups[key].tag = segmentTypes.DetectionTag(fmt.Sprintf("%s#%d", tag, i+1))
			gs = append(gs, groups[key])
		}
	}
	return gs
}

// punchHoles reads back the data written to path and gives each group of
// each ecosystem its condition.
func punchHoles(path string, plan map[ecosystemTypes.Ecosystem][]*holeGroup) error {
	data, err := func() (dataTypes.Data, error) {
		f, err := os.Open(path)
		if err != nil {
			return dataTypes.Data{}, errors.Wrapf(err, "open %s", path)
		}
		defer f.Close()

		var data dataTypes.Data
		if err := json.UnmarshalRead(f, &data); err != nil {
			return dataTypes.Data{}, errors.Wrapf(err, "decode %s", path)
		}
		return data, nil
	}()
	if err != nil {
		return errors.Wrap(err, "read data")
	}

	for _, e := range slices.Sorted(maps.Keys(plan)) {
		if err := punchEcosystemHoles(&data, e, plan[e]); err != nil {
			return errors.Wrapf(err, "punch holes in %s", e)
		}
		for _, g := range plan[e] {
			for _, r := range g.raws {
				if !slices.Contains(data.DataSource.Raws, r) {
					data.DataSource.Raws = append(data.DataSource.Raws, r)
				}
			}
		}
	}

	if err := util.Write(path, data, true); err != nil {
		return errors.Wrapf(err, "write %s", path)
	}
	return nil
}

// punchEcosystemHoles adds the condition of each group to the detection of
// the ecosystem, and moves the group's CVEs to its tag. The untagged condition
// is dropped with the advisory's untagged segment once no CVE is left on it,
// since vuls reports an advisory matched through a segment none of its CVEs
// carries as a vulnerability of its own.
func punchEcosystemHoles(data *dataTypes.Data, ecosystem ecosystemTypes.Ecosystem, groups []*holeGroup) error {
	di := slices.IndexFunc(data.Detections, func(d detectionTypes.Detection) bool { return d.Ecosystem == ecosystem })
	if di < 0 {
		return errors.Errorf("detection not found. ecosystem: %s", ecosystem)
	}
	d := &data.Detections[di]

	var untagged []int
	for i, c := range d.Conditions {
		if c.Tag == "" {
			untagged = append(untagged, i)
		}
	}
	if len(untagged) != 1 {
		return errors.Errorf("unexpected number of untagged conditions. expected: %d, actual: %d", 1, len(untagged))
	}
	base := d.Conditions[untagged[0]].Criteria

	seg := segmentTypes.Segment{Ecosystem: ecosystem}
	for _, g := range groups {
		used := make(map[criterionKey]struct{}, len(g.holes))
		ca, err := g.criteria(base, used)
		if err != nil {
			return errors.Wrapf(err, "punch holes for %s", g.tag)
		}
		for _, k := range slices.SortedFunc(maps.Keys(g.holes), compareCriterionKey) {
			if _, ok := used[k]; !ok {
				return errors.Errorf("criterion not found. package: %s, arch: %s, fixed: %s", k.name, k.arch, k.fixed)
			}
		}
		d.Conditions = append(d.Conditions, conditionTypes.Condition{
			Criteria: ca,
			Tag:      g.tag,
		})

		tagged := segmentTypes.Segment{Ecosystem: ecosystem, Tag: g.tag}
		for _, c := range g.cves {
			n := 0
			for vi := range data.Vulnerabilities {
				if data.Vulnerabilities[vi].Content.ID != c {
					continue
				}
				if si := slices.Index(data.Vulnerabilities[vi].Segments, seg); si >= 0 {
					data.Vulnerabilities[vi].Segments[si] = tagged
					n++
				}
			}
			if n == 0 {
				return errors.Errorf("vulnerability not found. id: %s, ecosystem: %s", c, ecosystem)
			}
		}
		n := 0
		for ai := range data.Advisories {
			if slices.Contains(data.Advisories[ai].Segments, seg) {
				data.Advisories[ai].Segments = append(data.Advisories[ai].Segments, tagged)
				n++
			}
		}
		if n == 0 {
			return errors.Errorf("advisory not found. ecosystem: %s", ecosystem)
		}
	}

	if !slices.ContainsFunc(data.Vulnerabilities, func(v vulnerabilityTypes.Vulnerability) bool { return slices.Contains(v.Segments, seg) }) {
		d.Conditions = slices.Delete(d.Conditions, untagged[0], untagged[0]+1)
		for ai := range data.Advisories {
			data.Advisories[ai].Segments = slices.DeleteFunc(data.Advisories[ai].Segments, func(s segmentTypes.Segment) bool { return s == seg })
		}
	}

	return nil
}

// criteria returns a copy of ca with the holes taken out of its packages,
// recording in used the packages found.
func (g holeGroup) criteria(ca criteriaTypes.Criteria, used map[criterionKey]struct{}) (criteriaTypes.Criteria, error) {
	c := criteriaTypes.Criteria{
		Operator:     ca.Operator,
		Repositories: slices.Clone(ca.Repositories),
	}
	if len(ca.Criterias) > 0 {
		c.Criterias = make([]criteriaTypes.Criteria, 0, len(ca.Criterias))
		for _, sub := range ca.Criterias {
			s, err := g.criteria(sub, used)
			if err != nil {
				return criteriaTypes.Criteria{}, errors.Wrap(err, "punch holes in criteria")
			}
			c.Criterias = append(c.Criterias, s)
		}
	}
	if len(ca.Criterions) > 0 {
		c.Criterions = make([]criterionTypes.Criterion, 0, len(ca.Criterions))
		for _, cn := range ca.Criterions {
			cns, err := g.criterions(cn, used)
			if err != nil {
				return criteriaTypes.Criteria{}, errors.Wrap(err, "punch holes in criterion")
			}
			c.Criterions = append(c.Criterions, cns...)
		}
	}
	return c, nil
}

// criterions returns cn with the holes taken out, split by architecture where
// the holes differ, or cn itself where it has none.
func (g holeGroup) criterions(cn criterionTypes.Criterion, used map[criterionKey]struct{}) ([]criterionTypes.Criterion, error) {
	if cn.Type != criterionTypes.CriterionTypeVersion || cn.Version == nil || cn.Version.Package.Binary == nil || cn.Version.Affected == nil || len(cn.Version.Affected.Fixed) != 1 {
		return []criterionTypes.Criterion{cn}, nil
	}
	name, fixed := cn.Version.Package.Binary.Name, cn.Version.Affected.Fixed[0]

	type split struct {
		holes  []hole
		arches []string
	}
	var splits []split
	for _, a := range cn.Version.Package.Binary.Architectures {
		k := criterionKey{name: name, arch: a, fixed: fixed}
		hs, ok := g.holes[k]
		if ok {
			used[k] = struct{}{}
		}
		i := slices.IndexFunc(splits, func(s split) bool { return slices.Equal(s.holes, hs) })
		if i < 0 {
			splits = append(splits, split{holes: hs})
			i = len(splits) - 1
		}
		splits[i].arches = append(splits[i].arches, a)
	}
	if !slices.ContainsFunc(splits, func(s split) bool { return len(s.holes) > 0 }) {
		return []criterionTypes.Criterion{cn}, nil
	}

	if want := []rangeTypes.Range{{LessThan: fixed}}; !slices.Equal(cn.Version.Affected.Range, want) {
		return nil, errors.Errorf("unexpected range of %s. expected: %+v, actual: %+v", name, want, cn.Version.Affected.Range)
	}

	cns := make([]criterionTypes.Criterion, 0, len(splits))
	for _, s := range splits {
		vc := *cn.Version
		vc.Package.Binary = &binaryPackageTypes.Package{
			Name:          name,
			Architectures: s.arches,
		}
		vc.Affected = &affectedTypes.Affected{
			Type:  cn.Version.Affected.Type,
			Range: punchedRanges(fixed, s.holes),
			Fixed: []string{fixed},
		}
		cns = append(cns, criterionTypes.Criterion{
			Type:    cn.Type,
			Version: &vc,
		})
	}
	return cns, nil
}

// punchedRanges returns (-inf, fixed) without the holes, given merged and in
// ascending order: [{lt: from_1}, {ge: to_1, lt: from_2}, ..., {ge: to_k, lt:
// fixed}], the last left out where the last hole ends at fixed.
func punchedRanges(fixed string, holes []hole) []rangeTypes.Range {
	if len(holes) == 0 {
		return []rangeTypes.Range{{LessThan: fixed}}
	}

	rs := make([]rangeTypes.Range, 0, len(holes)+1)
	rs = append(rs, rangeTypes.Range{LessThan: holes[0].from})
	for i, h := range holes {
		lt := fixed
		if i+1 < len(holes) {
			lt = holes[i+1].from
		}
		if i+1 == len(holes) && h.to == fixed {
			break
		}
		rs = append(rs, rangeTypes.Range{GreaterEqual: h.to, LessThan: lt})
	}
	return rs
}
