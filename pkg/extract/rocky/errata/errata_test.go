package errata_test

import (
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/rocky/errata"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
)

func TestExtract(t *testing.T) {
	tests := []struct {
		name     string
		args     string
		golden   string
		hasError bool
	}{
		{
			name:   "happy",
			args:   "./testdata/fixtures/happy",
			golden: "./testdata/golden/happy",
		},
		// Synthetic kernel advisories: CVEs listed again by a newer minor's
		// advisory after being fixed by an older minor's (9.7, 9.8 -> 9.9,
		// 9.0, 9.1 -> 9.4 with 9.2 and 9.3 absent, the kernel-rt source
		// package of 8.8 -> 8.10). The x86_64 build of RLSA-2026:90001 (9.0)
		// has a release other than its source package's, so it goes by its
		// dist tag, and gives no hole to the kernel builds. linux-firmware in
		// the 9.8 and 9.9 advisories is of a source package of its own and
		// goes by its dist tag: 9.9's gets a hole from 9.8's, and the groups
		// with it get the tag of any other hole. The SIG Cloud advisories
		// (RXSA) are left as they are and give no fixes: CVE-2026-0004, fixed
		// in 9.8 by RXSA-2026:90011 only, gets no hole, and CVE-2026-0005,
		// fixed in 9.8 by RLSA-2026:90008 too, gets a hole from
		// RLSA-2026:90008's fix.
		{
			name:   "kernel",
			args:   "./testdata/fixtures/kernel",
			golden: "./testdata/golden/kernel",
		},
		// bpftool of 9.9 older than bpftool of 9.8: 9.8's hole starts above
		// 9.9's fix and goes nowhere, while 9.9's starts below 9.8's fix and
		// goes into it, under the tag of any other hole.
		{
			name:   "kernel-unordered",
			args:   "./testdata/fixtures/kernel-unordered",
			golden: "./testdata/golden/kernel-unordered",
		},
		// Synthetic advisories of updates: curl and libcurl fixed in 9.8 and
		// listed again by 9.9 (CVE-2026-0101; CVE-2026-0103 is 9.9's only),
		// libnghttp2 fixed by a GA build of 9.9, which gets 9.8's hole too,
		// expat of 9.9 fixed where 9.8's hole ends, so that its range ends at
		// 9.8's fix, sqlite-libs fixed by a GA build of 9.8, which gives no
		// hole, grub2-tools with Rocky Linux's suffix after the dist tag,
		// and lrzsz of 10.3 made from a lower release than 10.2's, whose
		// fixed builds go out of 10.2's range.
		{
			name:   "zstream",
			args:   "./testdata/fixtures/zstream",
			golden: "./testdata/golden/zstream",
		},
		// A 9.8 build with .cloud in its release under the distribution's
		// product: the 9.9 advisory's hole from its fix is a version vuls
		// cannot compare with the ones around it.
		{
			name:     "kernel-uncomparable",
			args:     "./testdata/fixtures/kernel-uncomparable",
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()

			fixturePath, err := utiltest.QueryUnescapeFileTree(t.TempDir(), tt.args)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}

			err = errata.Extract(fixturePath, errata.WithDir(dir))
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred, test passed
				return
			default:
				if err := utiltest.Diff(tt.golden, dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

func TestParseNEVRA(t *testing.T) {
	type want struct {
		name    string
		ev      string
		release string
		arch    string
	}
	tests := []struct {
		name    string
		args    string
		want    want
		wantErr bool
	}{
		{
			name: "binary package",
			args: "kernel-0:5.14.0-687.59.1.el9_8.x86_64.rpm",
			want: want{name: "kernel", ev: "0:5.14.0", release: "687.59.1.el9_8", arch: "x86_64"},
		},
		{
			name: "source package with a dash in its name",
			args: "kernel-rt-0:4.18.0-553.5.1.rt7.346.el8_10.src.rpm",
			want: want{name: "kernel-rt", ev: "0:4.18.0", release: "553.5.1.rt7.346.el8_10", arch: "src"},
		},
		{
			name: "module package",
			args: "nodejs-1:20.19.5-1.module+el9.7.0+40345+2bf6a5a1.x86_64.rpm",
			want: want{name: "nodejs", ev: "1:20.19.5", release: "1.module+el9.7.0+40345+2bf6a5a1", arch: "x86_64"},
		},
		{
			name: "without .rpm",
			args: "bpftool-0:7.6.0-687.59.1.el9_8.aarch64",
			want: want{name: "bpftool", ev: "0:7.6.0", release: "687.59.1.el9_8", arch: "aarch64"},
		},
		{
			name:    "no release",
			args:    "kernel-0:5.14.0.x86_64.rpm",
			wantErr: true,
		},
		{
			name:    "no arch",
			args:    "kernel-0:5.14.0-687",
			wantErr: true,
		},
		{
			name:    "empty",
			args:    "",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, ev, release, arch, err := errata.ParseNEVRA(tt.args)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseNEVRA() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got := (want{name: name, ev: ev, release: release, arch: arch}); got != tt.want {
				t.Errorf("ParseNEVRA() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestMajorOf(t *testing.T) {
	tests := []struct {
		name    string
		args    string
		want    int
		wantErr bool
	}{
		{name: "major", args: "Rocky Linux 9 x86_64", want: 9},
		{name: "minor", args: "Rocky Linux 9.6 aarch64", want: 9},
		{name: "legacy", args: "Rocky Linux 8.6 x86_64 (Legacy)", want: 8},
		{name: "SIG Cloud", args: "Rocky Linux 9 SIG Cloud x86_64", want: 9},
		{name: "two digits", args: "Rocky Linux 10 riscv64", want: 10},
		{name: "no version", args: "Rocky Linux x86_64", wantErr: true},
		{name: "another distribution", args: "AlmaLinux 9 x86_64", wantErr: true},
		{name: "empty", args: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := errata.MajorOf(tt.args)
			if (err != nil) != tt.wantErr {
				t.Fatalf("MajorOf() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("MajorOf() = %d, want %d", got, tt.want)
			}
		})
	}
}
