package util

import (
	"path"
	"strings"
)

// IsLinuxKbuild reports whether the file at name, a path in the tree, is one Kbuild
// or Kconfig reads: Makefile and Kbuild, Kconfig, and the files they include,
// which are named after them (Makefile.lib, Kbuild.include, Kconfig.debug and
// the like). The one exception is scripts/subarch.include, which the top
// Makefile includes to map `uname -m` to the directory under arch/.
func IsLinuxKbuild(name string) bool {
	if name == "scripts/subarch.include" {
		return true
	}

	base := path.Base(name)
	for _, p := range []string{"Makefile", "Kbuild", "Kconfig"} {
		if strings.HasPrefix(base, p) {
			return true
		}
	}
	return false
}
