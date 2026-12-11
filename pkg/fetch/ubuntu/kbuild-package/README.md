# Ubuntu kernel package Kbuild data

This fetcher collects evidence for one explicitly selected Ubuntu kernel build.
Install `dpkg-deb` and `dpkg-source` on the runner. The fetcher extracts
archives without installing packages or running their maintainer scripts.

```sh
vuls-data-update fetch ubuntu-kbuild-package \
  pkg/fetch/ubuntu/kbuild-package/jammy-example.json --dir ./ubuntu-kbuild
```

The example pins the Jammy amd64 `5.15.0-160.170` signed and unsigned images,
the main, extra and iwlwifi module packages, and the buildinfo and headers
packages. The source package versions are checked against the binary metadata
and the signed wrapper's exact dependency on the unsigned image. The shipped
config, `modules.order`, `modules.builtin`, and the paths of the actual
modules are recorded separately. Every ordered module must occur in the
supplied packages. Additional modules found in those packages are retained.

## Archived releases

The manifest is the acquisition record. Pin each binary package and source
descriptor by SHA-256 from trusted publication metadata or a previously
verified copy. Use the package's complete original version and architecture.
The suite and `osVersion` identify the OS release, while `release` is the
running kernel's release string.

Use the exact-version Launchpad source publication, a dated Ubuntu Snapshot
when available, or the old-releases archive for an EOL suite. These can be
mixed in the same manifest. Source constituents default to the directory of
the requested descriptor URL. `sourceFiles` can override individual URLs by
filename. The descriptor's SHA-256 still controls what may be accepted.
The Jammy example fetches the descriptor from Launchpad and the exact source
diff from Ubuntu Snapshot. A missing or mismatched artifact fails the target
without publishing a new build. The fetcher verifies the pinned hashes;
the operator is responsible for establishing trust in the manifest pins.

This implementation expects the signed/unsigned split and a separate
`linux-modules` package. An older suite with a different packaging layout
needs an additional package resolver. The fetcher consumes explicit targets,
so historical backfills can be added incrementally as exact files become
available. It does not enumerate archived releases.

## Raw layout

The versioned `index.json` identifies the dataset. A complete build is added
under `builds/<id>/` after all its requested inputs pass verification.
`build.json` records the build, package and source provenance and points to
the shared `trees/<id>/` Kbuild input. Running another manifest against the
same directory retains earlier builds. This initial consumer mode is for
reporting and validation in kernel-reachability.
