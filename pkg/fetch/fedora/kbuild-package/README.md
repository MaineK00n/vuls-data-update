# Fedora kernel package Kbuild data

`fetch fedora-kbuild-package MANIFEST --dir DIR` archives one explicit Fedora
build. Install GNU tar, xz, and Git. The fetcher reads RPM headers and payloads
without installing the packages or running scriptlets. Pick a new output
directory for each build. The checked-in example pins the Fedora 43 x86_64
build `7.2.15-100.fc43` from Koji.

```sh
vuls-data-update fetch fedora-kbuild-package \
  pkg/fetch/fedora/kbuild-package/fedora-43-example.json --dir ./fedora-43
mv ./fedora-43/raw ./fedora-43/raw-before
vuls-data-update fetch fedora-kbuild-package --offline --dir ./fedora-43
diff -r ./fedora-43/raw-before ./fedora-43/raw
```

`origin/blobs/` holds the byte-for-byte SRPM and binary RPMs by SHA-256.
`origin/manifest.json` records their URLs, pins, and the reviewed source
preparation. The fetcher verifies each binary RPM's NEVRA and `SOURCERPM`
against the source build. The source plan pins the spec and selects its
tarball, build files and patches. The example copies `Makefile.rhelver`
and applies the Fedora patch with Git. It omits the empty test patch and
does not run the spec's shell commands. A build with a different source plan
needs its own manifest.

`raw/` records the source path inventory and Kbuild files, the distribution
config and two module lists, and module paths grouped by their corresponding
build paths. If supplied, `kernel-devel` must match the distributed config.
The standard split RPMs are labeled `standard-split`; modules in
`kernel-modules-internal` are labeled `koji-internal` and keep their original
RPM paths alongside the normalized `kernel/` keys. All supplied RPMs in
this example are Koji artifacts. Publication in Fedora repository metadata
and installation on a host are separate from this evidence.

The manifest pins bytes and records the intended source. Establish the
trustworthiness of the manifest separately. The fetcher checks RPM identity
and hashes. This dataset is diagnostic evidence for the selected build.
