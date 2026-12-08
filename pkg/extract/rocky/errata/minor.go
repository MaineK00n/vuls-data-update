package errata

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/internal/rhelminor"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/rocky/errata"
)

// The builds of a minor release that have their own minor's fix are taken
// out of the other minors' advisories by rhelminor. Where Rocky Linux's data
// has no fix to go by, nothing is taken out: e.g. of the kernel it has the
// kernel-rt advisories only of 9.2, the SIG Cloud ones only of 9.3, one
// advisory of 9.5, and those from 2025-10-04 on of 9.6.
//
// A Rocky Linux SIG's builds (SIG Cloud's kernel in RXSA, e.g.
// 5.14.0-687.61.1.el9_8.cloud.1.0) are written into rocky:<major> too, but
// left out here, and their criteria keep their ranges. Their fixes are no own
// fixes: a SIG Cloud release sorts just above the build it is made from, among
// the distribution's builds of the minor, and those need not have a fix the
// SIG build carries. Nor can their criteria take holes made of the
// distribution's versions: the rpm comparison for rocky refuses a version with
// ".cloud" against one without, and Affected.Accept skips a range it cannot
// compare, so a SIG Cloud kernel would match none of the ranges, and the
// distribution's kernels would match some.

// kernelSRPMs are the source packages whose binaries are kernel builds.
// kernel-rt is a source package of its own on Rocky Linux 8 and 9.0-9.2, with
// the release numbers of the kernel of the same minor (e.g.
// 5.14.0-162.12.1.rt21.175.el9_1).
var kernelSRPMs = []string{"kernel", "kernel-rt"}

// minorAdvisories returns the builds and the CVEs of an advisory written to
// path, one for each major it has builds of.
//
// The builds of an advisory are its binary packages but a modular one (with
// module info, or with a .module+el release without it, which gets an
// unconverted criterion) and a build for a Rocky Linux SIG (see above).
//
// The errata do not tell which source package a binary package is built
// from, but list the source packages: a binary package is taken for a kernel
// build when it has the release of a kernel source package of the advisory,
// as the binary packages of a source package do (bpftool too, with a version
// of its own). Any other build goes by its dist tag (see rhelminor).
//
// A kernel's binary package the errata do not list that way goes by its dist
// tag too. That can leave a host that has its own minor's fix reported, but
// never takes out a build without it. It is the case of the x86_64 and noarch
// builds of RLSA-2022:7318 (5.14.0-70.30.1.el9_0, listed with the source
// package of 5.14.0-70.30.1.el9 only).
func minorAdvisories(path string, fetched errata.Advisory, raws []string) ([]rhelminor.Advisory, error) {
	var releases []string
	for _, p := range fetched.Packages {
		name, _, release, arch, err := parseNEVRA(p.NEVRA)
		if err != nil {
			return nil, errors.Wrap(err, "parse nevra")
		}
		if arch == "src" && p.ModuleName == nil && p.ModuleStream == nil && slices.Contains(kernelSRPMs, name) && !slices.Contains(releases, release) {
			releases = append(releases, release)
		}
	}

	builds := make(map[int][]rhelminor.Build)
	for _, p := range fetched.Packages {
		name, ev, release, arch, err := parseNEVRA(p.NEVRA)
		if err != nil {
			return nil, errors.Wrap(err, "parse nevra")
		}
		if arch == "src" || p.ModuleName != nil || p.ModuleStream != nil || strings.Contains(release, ".module+el") {
			continue
		}
		epoch, version, ok := strings.Cut(ev, ":")
		if !ok {
			return nil, errors.Errorf("unexpected nevra format. expected: %q, actual: %q", "<name>-<epoch>:<version>-<release>.<arch>", p.NEVRA)
		}
		major, err := majorOf(p.ProductName)
		if err != nil {
			return nil, errors.Wrap(err, "parse product name")
		}
		sig, err := sigProduct(p.ProductName)
		if err != nil {
			return nil, errors.Wrap(err, "parse product name")
		}
		if sig {
			continue
		}
		builds[major] = append(builds[major], rhelminor.Build{
			Name:    name,
			Arch:    arch,
			Epoch:   epoch,
			Version: version,
			Release: release,
			Kernel:  slices.Contains(releases, release),
		})
	}

	cves := make([]vulnerabilityContentTypes.VulnerabilityID, 0, len(fetched.CVEs))
	for _, c := range fetched.CVEs {
		cves = append(cves, vulnerabilityContentTypes.VulnerabilityID(c.CVE))
	}

	// in the order of the majors, so that what fails first does not depend
	// on map order
	as := make([]rhelminor.Advisory, 0, len(builds))
	for _, major := range slices.Sorted(maps.Keys(builds)) {
		as = append(as, rhelminor.Advisory{
			ID:        fetched.Name,
			Path:      path,
			Ecosystem: ecosystemTypes.Ecosystem(fmt.Sprintf("%s:%d", ecosystemTypes.EcosystemTypeRocky, major)),
			Raws:      raws,
			CVEs:      cves,
			Builds:    builds[major],
		})
	}
	return as, nil
}

// sigProduct reports whether a product is one of a Rocky Linux SIG (Special
// Interest Group), whose builds are left out, e.g. "Rocky Linux 9 SIG
// Cloud x86_64". The distribution's own products read "Rocky Linux <version>
// <arch>", with " (Legacy)" for an older minor's. Any other product is an
// error rather than taken for the distribution's: a SIG's fixes taken for own
// fixes would take out builds of the distribution that need not have them,
// and its criteria would get holes vuls cannot compare them with.
func sigProduct(product string) (bool, error) {
	_, rest, _ := strings.Cut(strings.TrimPrefix(product, "Rocky Linux "), " ")
	switch fs := strings.Fields(rest); {
	case len(fs) > 0 && fs[0] == "SIG":
		return true, nil
	case len(fs) == 1, len(fs) == 2 && fs[1] == "(Legacy)":
		return false, nil
	default:
		return false, errors.Errorf("unexpected product name format. expected: %q, actual: %q", "Rocky Linux <version>( SIG <name>) <arch>( (Legacy))", product)
	}
}
