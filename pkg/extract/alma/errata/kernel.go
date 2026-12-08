package errata

import (
	"fmt"
	"slices"
	"strings"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/internal/rhelminor"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/alma/errata"
)

// Kernel builds of an older minor release that have their own minor's fix
// are taken out of the advisories by rhelminor. Where AlmaLinux's data has
// no fix to go by, nothing is taken out: the 9.3 kernel advisories are
// missing from the data, and AlmaLinux 10 keeps only the noarch packages of
// the kernel advisories of a superseded minor.

// kernelSRPMs are the source packages whose binaries are kernel builds.
// kernel-rt is a source package of its own on AlmaLinux 8 and 9.0-9.2, with
// the release numbers of the kernel of the same minor (e.g.
// 4.18.0-553.5.1.rt7.346.el8_10).
var kernelSRPMs = []string{"kernel", "kernel-rt"}

// kernelAdvisory returns the kernel builds and the CVEs of an advisory
// written to path.
func kernelAdvisory(path, osver string, fetched errata.Erratum, raws []string) rhelminor.Advisory {
	var builds []rhelminor.Build
	for _, p := range fetched.Packages {
		if p.Module != "" || !slices.Contains(kernelSRPMs, srpmName(p.Src)) {
			continue
		}
		builds = append(builds, rhelminor.Build{
			Name:    p.Name,
			Arch:    p.Arch,
			Epoch:   p.Epoch,
			Version: p.Version,
			Release: p.Release,
			Kernel:  true,
		})
	}

	var cves []vulnerabilityContentTypes.VulnerabilityID
	for _, r := range fetched.References {
		if r.Type == "cve" {
			cves = append(cves, vulnerabilityContentTypes.VulnerabilityID(r.ID))
		}
	}

	return rhelminor.Advisory{
		ID:        fetched.ID,
		Path:      path,
		Ecosystem: ecosystemTypes.Ecosystem(fmt.Sprintf("%s:%s", ecosystemTypes.EcosystemTypeAlma, osver)),
		Raws:      raws,
		CVEs:      cves,
		Builds:    builds,
	}
}

// srpmName returns the name of a source package from its file name, e.g.
// "kernel-rt" for "kernel-rt-4.18.0-553.5.1.rt7.346.el8_10.src.rpm".
func srpmName(filename string) string {
	nvr, ok := strings.CutSuffix(filename, ".src.rpm")
	if !ok {
		return ""
	}
	i := strings.LastIndex(nvr, "-")
	if i < 0 {
		return ""
	}
	j := strings.LastIndex(nvr[:i], "-")
	if j < 0 {
		return ""
	}
	return nvr[:j]
}
