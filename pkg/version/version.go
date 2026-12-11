// Package version reports the version of vuls-data-update a binary was built
// with.
package version

import (
	"fmt"
	"runtime/debug"
	"strings"
)

const modulePath = "github.com/MaineK00n/vuls-data-update"

// String returns "vuls-data-update <version>", with the version of the
// vuls-data-update module the Go toolchain recorded in the binary: the main
// module in vuls-data-update's own binary, a dependency in a program built on
// its packages. A binary installed with `go install ...@<revision>` and one
// built in a checkout both carry a pseudo-version naming the commit they were
// built from, the latter suffixed "+dirty" when the checkout had uncommitted
// changes or untracked files. A build that recorded no version, such as
// `go run` or a test binary, reads "(devel)", as does a dependency used from a
// go.work workspace, and a binary without build info, or without the module,
// reads "(unknown)". A replaced dependency reads as `go version -m` prints it,
// "vuls-data-update <version> => <path> <version>": the version required,
// then the replacement built in its place, a fork by its module path and
// version, a directory by its path and "(devel)".
func String() string {
	info, ok := debug.ReadBuildInfo()
	return format(info, ok)
}

func format(info *debug.BuildInfo, ok bool) string {
	if !ok {
		return "vuls-data-update (unknown)"
	}

	m := module(info)
	if m == nil {
		return "vuls-data-update (unknown)"
	}
	if m.Replace != nil {
		return fmt.Sprintf("vuls-data-update %s => %s %s", versionOf(m), m.Replace.Path, versionOf(m.Replace))
	}
	return fmt.Sprintf("vuls-data-update %s", versionOf(m))
}

// UserAgent returns the User-Agent the fetchers send,
// "vuls-data-update/<version> (+https://github.com/MaineK00n/vuls-data-update)",
// so that whoever runs a server can tell what is asking and where to find it.
// The version is the one String reports, or, for a replaced dependency, that
// of the replacement built in its place, with what a token cannot hold left
// out: "(devel)" reads "devel", and "(unknown)" "unknown".
func UserAgent() string {
	info, ok := debug.ReadBuildInfo()
	return userAgent(info, ok)
}

func userAgent(info *debug.BuildInfo, ok bool) string {
	v := "(unknown)"
	if ok {
		if m := module(info); m != nil {
			if m.Replace != nil {
				m = m.Replace
			}
			v = versionOf(m)
		}
	}
	return fmt.Sprintf("vuls-data-update/%s (+https://%s)", token(v), modulePath)
}

// module returns the vuls-data-update module in info, the main module or a
// dependency, or nil when it is neither.
func module(info *debug.BuildInfo) *debug.Module {
	if info.Main.Path == modulePath {
		return &info.Main
	}
	for _, d := range info.Deps {
		if d.Path == modulePath {
			return d
		}
	}
	return nil
}

// token returns v with only the characters an RFC 9110 token may hold, or
// "unknown" when none is left.
func token(v string) string {
	t := strings.Map(func(r rune) rune {
		switch {
		case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9', strings.ContainsRune("!#$%&'*+-.^_`|~", r):
			return r
		default:
			return -1
		}
	}, v)
	if t == "" {
		return "unknown"
	}
	return t
}

// versionOf returns the version recorded for m, or, when none is, "(devel)",
// which is what the toolchain records for a module it has no version of.
func versionOf(m *debug.Module) string {
	if m.Version == "" {
		return "(devel)"
	}
	return m.Version
}
