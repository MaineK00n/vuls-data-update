package errata

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/internal/rhelkernel"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/rocky/errata"
)

// Kernel builds of an older minor release that have their own minor's fix
// are taken out of the advisories by rhelkernel. Where Rocky Linux's data
// has no fix to go by, nothing is taken out: of 9.2 it has the kernel-rt
// advisories only, of 9.3 the SIG Cloud ones only, of 9.5 one kernel
// advisory, and of 9.6 those from 2025-10-04 on.
//
// Rocky Linux SIG Cloud's kernel (RXSA, e.g. 5.14.0-687.61.1.el9_8.cloud.1.0)
// is written into rocky:<major> too, but its builds are left out, and its
// criteria keep their ranges. Its fixes are no own fixes: a SIG Cloud release
// sorts just above the build it is made from, among the distribution's
// builds of the minor, and those need not have a fix the SIG kernel carries.
// Nor can its criteria take holes made of the distribution's versions: the
// rpm comparison for rocky refuses a version with ".cloud" against one
// without, and Affected.Accept skips a range it cannot compare, so a SIG
// Cloud kernel would match none of the ranges, and the distribution's
// kernels would match some.

// kernelSRPMs are the source packages whose binaries are kernel builds.
// kernel-rt is a source package of its own on Rocky Linux 8 and 9.0-9.2,
// with the release numbers of the kernel of the same minor (e.g.
// 5.14.0-162.12.1.rt21.175.el9_1).
var kernelSRPMs = []string{"kernel", "kernel-rt"}

// kernelAdvisories returns the kernel builds and the CVEs of an advisory
// written to path, one for each major it has kernel builds of.
//
// The errata do not tell which source package a binary package is built
// from, but list the source packages: a binary package is taken for a
// kernel build when it has the release of a kernel source package of the
// advisory, as the binary packages of a source package do (bpftool too, with
// a version of its own). A build for a Rocky Linux SIG is left out (see
// above).
//
// A kernel's binary package the errata do not list that way keeps its range
// and gives no own fix. That can leave a host that has its own minor's fix
// reported, but never takes out a build without it. It is the case of the
// x86_64 and noarch builds of RLSA-2022:7318 (5.14.0-70.30.1.el9_0, listed
// with the source package of 5.14.0-70.30.1.el9 only, so 9.0 x86_64 gets no
// holes).
func kernelAdvisories(path string, fetched errata.Advisory, raws []string) ([]rhelkernel.Advisory, error) {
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
	if len(releases) == 0 {
		return nil, nil
	}

	builds := make(map[int][]rhelkernel.Build)
	for _, p := range fetched.Packages {
		name, ev, release, arch, err := parseNEVRA(p.NEVRA)
		if err != nil {
			return nil, errors.Wrap(err, "parse nevra")
		}
		if arch == "src" || p.ModuleName != nil || p.ModuleStream != nil || !slices.Contains(releases, release) {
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
		builds[major] = append(builds[major], rhelkernel.Build{
			Name:    name,
			Arch:    arch,
			Epoch:   epoch,
			Version: version,
			Release: release,
		})
	}

	cves := make([]vulnerabilityContentTypes.VulnerabilityID, 0, len(fetched.CVEs))
	for _, c := range fetched.CVEs {
		cves = append(cves, vulnerabilityContentTypes.VulnerabilityID(c.CVE))
	}

	// in the order of the majors, so that what fails first does not depend
	// on map order
	as := make([]rhelkernel.Advisory, 0, len(builds))
	for _, major := range slices.Sorted(maps.Keys(builds)) {
		as = append(as, rhelkernel.Advisory{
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
// Interest Group), whose kernel builds are left out, e.g. "Rocky Linux 9 SIG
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
