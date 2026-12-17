package servicing_test

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/microsoft/servicing"
	microsoftkbTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb"
	microsoftkbSupersedesTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb/supersedes"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
)

// The fixtures are articles as fetched, chosen for what decides a chain.
//
// dotnetframework/windows-11/22h2 carries no build numbers, so its six are
// ordered by the date in the title -- which four of them file under a folder
// month that is not their release month, the shape the path must not be trusted
// for.
//
// Two of the six share a release date, from the months this directory held two
// lines: a 22H2 and a 23H2 package, run side by side before merging back. They
// do not supersede each other, and the August article before them is taken up
// by the 22H2 of September alone, which is the edge msuc records -- the title's
// products decide which of a shared date links, because the directory has said
// they are one line and is wrong.
//
// 25h2 and 26h1 are filed with no month at all, which is what the series has to
// read the path carefully enough to see. They are lines of their own, and the
// May 2026 article of each shares its date with the other's without joining it.
//
// os/windows-11 carries build numbers, and holds three lines at once. 26200 and
// 26100 run together; 28000 is a version of its own and links to neither. The
// cumulative update of the second Tuesday and the out-of-band and Preview that
// follow it are one line in the same builds, as they have been since October
// 2019 -- the July 18th Out-of-band at .8894 supersedes the 14th's cumulative
// update, and the July 28th Preview at .8973 the Out-of-band.
//
// os/windows-server is there for the build number that is not unique: Windows
// Server 2025 is 26100 as Windows 11 24H2 is, with its own KB at a revision
// Windows 11 also ships. It belongs to neither of the other chains.
//
// The bare dotnetframework line has no product in its path. It holds the
// Windows Server 2008 SP2 updates of 2025, a rollup in January and a rollup and
// a Security Only update in October, and the Windows Server 2012 and 2012 R2
// rollups of 2026 side by side, May's and July's here. Each release is chained
// on its own, by the release its title names: each rollup supersedes the one
// before it of its own release, and October's 2008 SP2 rollup the Security
// Only update of its month.
//
// os/windows-10 holds the two titles that are punctuated like no others, "KB
// 3216755" spaced and "March 18 2021" without its comma, both of which read as
// no update at all if taken literally.
//
// os/windows-7 holds the one "(Monthly rollup)" Microsoft has spelled in lower
// case, against the November rollup that supersedes it.
//
// os/windows holds the two Microsoft filed away from their build lines, which
// run in full under os/windows-10. Nothing about either article is wrong, so
// they are read correctly and chain to nothing -- the failure no other warning
// can see, and the reason there is one that can.
//
// os/hotpatch/windows-11 carries build numbers and is not ordered by them. A
// hotpatch supersedes the hotpatches before it back to the last baseline and no
// further, so December's supersedes November's and February's supersedes
// nothing -- the January baseline between them is what restarts the series, and
// it names no KB, which is why a baseline is read whether or not it does. The
// October and April baselines do name one, and are not recorded under it: the
// KB is the announcement's own, not an update anything installs. The March
// out-of-band sits beside March's monthly hotpatch, superseding February's as it
// does, and the out-of-band ones of November and January are superseded by
// nothing. The directory is the year alone, and the series has to lose it for
// December and February to be in one series at all.
//
// os/hotpatch/windows-server-2025 files November's and December's under the
// same KBs as Windows 11, which take the edge in both series and name both, and
// its own February hotpatch after a January baseline of its own. It also holds
// a Security Update for Windows Server Update Services filed among the
// hotpatches, which is neither a hotpatch nor a baseline, and is recorded and
// left unchained.
//
// os/hotpatch/preview/windows-11 is a level deeper and has to lose its year the
// same way. Its January 2025 baseline is filed under 2024, and it still parts
// December's preview from February's.
//
// Two articles name no KB. A series listing carries its hub page and its end of
// servicing statement alongside the updates, and neither is one.
func TestExtract(t *testing.T) {
	tests := []struct {
		name     string
		args     string
		hasError bool
	}{
		{
			name: "happy",
			args: "./testdata/fixtures/happy",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			err := servicing.Extract(tt.args, servicing.WithDir(dir))
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				// error was expected and occurred, test passed
				return
			default:
				if err := utiltest.Diff(filepath.Join("testdata", "golden"), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

// The products a title names tell two articles of one date and one directory
// apart, two counting as one line on any overlap at all, and in the bare
// dotnetframework line they are the lines it chains along. So a release read out
// of a title that does not name one would join lines that should be apart, or
// make up one of its own, and would do it silently -- there is no output to
// notice it in. These are the shapes that decide it.
func TestProducts(t *testing.T) {
	tests := []struct {
		name  string
		title string
		want  []string
	}{
		{
			name:  "one release",
			title: "October 14, 2025-KB5066128 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 25H2",
			want:  []string{"25h2"},
		},
		{
			name:  "two releases, the shape a shared date has to be told apart by",
			title: "November 14, 2023-KB5032007 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 22H2 and Windows 11, version 23H2",
			want:  []string{"22h2", "23h2"},
		},
		{
			name:  "a build number is not a release",
			title: "April 14, 2026-KB5084165 Cumulative Update for .NET Framework 3.5 for Windows 11, version 26H1 (build 28000) and later",
			want:  []string{"26h1"},
		},
		{
			name:  "nor is a build number with a revision",
			title: "April 14, 2026-KB5084165 Cumulative Update for .NET Framework 3.5 for Windows 11, version 26H1 (build 28000.2525) and later",
			want:  []string{"26h1"},
		},
		{
			name:  "a year-shaped release still is",
			title: "July 14, 2026-KB5101005 Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows Server 2022",
			want:  []string{"2022"},
		},
		{
			name:  "the version list is not the product list",
			title: "July 14, 2026-Security and Quality Rollup for .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 for Windows Server 2012 (KB5102204)",
			want:  []string{"2012"},
		},
		{
			name:  "an R2 is a release of its own, filed beside the year it follows",
			title: "July 14, 2026-Security and Quality Rollup for .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 for Windows Server 2012 R2 (KB5102205)",
			want:  []string{"2012 r2"},
		},
		{
			name:  "and so is 2008 R2, beside 2008",
			title: "Description of the Security Only update for .NET Framework 4.6, 4.6.1, 4.6.2, 4.7, 4.7.1, and 4.7.2 for Windows 7 SP1 and Server 2008 R2 SP1, and for .NET Framework 4.6 for Server 2008 SP2 (KB 4344167)",
			want:  []string{"2008 r2", "2008"},
		},
		{
			name:  "an R2 after a hyphen is the same release",
			title: "July 14, 2026-Security and Quality Rollup for .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 for Windows Server 2012-R2 (KB5102205)",
			want:  []string{"2012 r2"},
		},
		{
			name:  "and after any other dash, spaced or not",
			title: "July 14, 2026-Security and Quality Rollup for .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 for Windows Server 2012 \u2013 R2 and Windows Server 2012\u2010R2 (KB5102205)",
			want:  []string{"2012 r2", "2012 r2"},
		},
		{
			name:  "and run into the year",
			title: "July 14, 2026-Security and Quality Rollup for .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 for Windows Server 2012R2 (KB5102205)",
			want:  []string{"2012 r2"},
		},
		{
			name:  "an OS title names none, and leaves the product to the directory",
			title: "October 11, 2016 — KB3185330 (Monthly rollup)",
			want:  nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(tt.want, servicing.Products(tt.title)); diff != "" {
				t.Errorf("products(). (-expected +got):\n%s", diff)
			}
		})
	}
}

// The bare dotnetframework line names no product in its path, so each release
// its titles name is chained on its own, whatever the others ship on the dates
// around it. These are the shapes that chaining the line by date as one gets
// wrong: a release missing from a date, a release between two of another, and a
// Security Only update in a month another release has a rollup in. A title
// naming two releases chains along both, one naming a version twice along it
// once, and one naming none along nothing, which is said. Two releases sharing
// a date is what the line is, and is not said; one release shipping twice on a
// date is, and so is a release that comes out with no supersedence at all
// beside one that does. An article whose title names OS builds is chained by
// them, as in any series, and is counted where they chain it. A series filed under nothing but its product's name,
// such as office, names its product, and is chained by date as one.
func TestExtractBareLine(t *testing.T) {
	type article struct {
		series, month, name, title string
	}
	title := func(date, kind, release, kb string) string {
		return fmt.Sprintf("%s-%s for .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 for %s (KB%s)", date, kind, release, kb)
	}
	const (
		rollup       = "Security and Quality Rollup"
		securityOnly = "Security Only Update"
		preview      = "Preview of Quality Rollup"
		cumulative   = "Cumulative Update"
		ws2008       = "Windows Server 2008 SP2"
		ws2012       = "Windows Server 2012"
		ws2012R2     = "Windows Server 2012 R2"
	)
	const (
		unchained = "no product in path and no release read from title, article is left unchained"
		twice     = "a series released more than one article of a track on one date"
		held      = "a series of several articles came out with no supersedence at all"
	)
	tests := []struct {
		name     string
		articles []article
		want     map[string][]string
		warnings []string
		logged   []string
	}{
		{
			name: "a release missing from a date",
			articles: []article{
				{month: "2026/04", name: "april-14-2026-r2", title: title("April 14, 2026", rollup, ws2012R2, "5900001")},
				{month: "2026/05", name: "may-12-2026", title: title("May 12, 2026", rollup, ws2012, "5900002")},
				{month: "2026/05", name: "may-12-2026-r2", title: title("May 12, 2026", rollup, ws2012R2, "5900003")},
				{month: "2026/07", name: "july-14-2026", title: title("July 14, 2026", rollup, ws2012, "5900004")},
				{month: "2026/08", name: "august-11-2026-r2", title: title("August 11, 2026", rollup, ws2012R2, "5900005")},
			},
			want: map[string][]string{"5900001": nil, "5900002": nil, "5900003": {"5900001"}, "5900004": {"5900002"}, "5900005": {"5900003"}},
		},
		{
			name: "a release between two of another",
			articles: []article{
				{month: "2025/10", name: "october-14-2025", title: title("October 14, 2025", rollup, ws2008, "5900011")},
				{month: "2026/04", name: "april-14-2026", title: title("April 14, 2026", rollup, ws2012, "5900012")},
				{month: "2026/05", name: "may-12-2026", title: title("May 12, 2026", rollup, ws2008, "5900013")},
			},
			want: map[string][]string{"5900011": nil, "5900012": nil, "5900013": {"5900011"}},
		},
		{
			name: "a Security Only update in a month another release has a rollup in",
			articles: []article{
				{month: "2025/10", name: "october-14-2025-security-only", title: title("October 14, 2025", securityOnly, ws2008, "5900021")},
				{month: "2025/10", name: "october-14-2025", title: title("October 14, 2025", rollup, ws2008, "5900022")},
				{month: "2025/10", name: "october-14-2025-2012", title: title("October 14, 2025", rollup, ws2012, "5900023")},
			},
			want: map[string][]string{"5900021": nil, "5900022": {"5900021"}, "5900023": nil},
		},
		{
			name: "a title naming two releases",
			articles: []article{
				{month: "2026/04", name: "april-14-2026", title: title("April 14, 2026", rollup, ws2012, "5900031")},
				{month: "2026/04", name: "april-14-2026-r2", title: title("April 14, 2026", rollup, ws2012R2, "5900032")},
				{month: "2026/05", name: "may-12-2026", title: title("May 12, 2026", rollup, ws2012+" and "+ws2012R2, "5900033")},
				{month: "2026/07", name: "july-14-2026", title: title("July 14, 2026", rollup, ws2012, "5900034")},
				{month: "2026/07", name: "july-14-2026-r2", title: title("July 14, 2026", rollup, ws2012R2, "5900035")},
			},
			want: map[string][]string{"5900031": nil, "5900032": nil, "5900033": {"5900031", "5900032"}, "5900034": {"5900033"}, "5900035": {"5900033"}},
		},
		{
			name: "a title naming no release",
			articles: []article{
				{month: "2026/04", name: "april-14-2026", title: title("April 14, 2026", rollup, ws2012, "5900041")},
				{month: "2026/04", name: "april-14-2026-embedded", title: title("April 14, 2026", rollup, "Windows Embedded 8 Standard", "5900042")},
				{month: "2026/05", name: "may-12-2026-embedded", title: title("May 12, 2026", rollup, "Windows Embedded 8 Standard", "5900043")},
				{month: "2026/05", name: "may-12-2026", title: title("May 12, 2026", rollup, ws2012, "5900044")},
			},
			want:     map[string][]string{"5900041": nil, "5900042": nil, "5900043": nil, "5900044": {"5900041"}},
			warnings: []string{unchained, held},
			logged:   []string{`msg="` + held + `" series=dotnetframework count=2`},
		},
		{
			name: "one release shipping twice on a date",
			articles: []article{
				{month: "2026/04", name: "april-14-2026", title: title("April 14, 2026", rollup, ws2012, "5900051")},
				{month: "2026/04", name: "april-14-2026-1", title: title("April 14, 2026", rollup, ws2012, "5900052")},
				{month: "2026/05", name: "may-12-2026", title: title("May 12, 2026", rollup, ws2012, "5900053")},
			},
			want:     map[string][]string{"5900051": nil, "5900052": nil, "5900053": {"5900051", "5900052"}},
			warnings: []string{twice},
			logged:   []string{`series="dotnetframework 2012"`},
		},
		{
			name: "a release that chains to nothing beside one that does",
			articles: []article{
				{month: "2026/04", name: "april-14-2026", title: title("April 14, 2026", rollup, ws2012, "5900111")},
				{month: "2026/04", name: "april-14-2026-r2", title: title("April 14, 2026", rollup, ws2012R2, "5900112")},
				{month: "2026/04", name: "april-14-2026-r2-1", title: title("April 14, 2026", rollup, ws2012R2, "5900113")},
				{month: "2026/05", name: "may-12-2026", title: title("May 12, 2026", rollup, ws2012, "5900114")},
			},
			want:     map[string][]string{"5900111": nil, "5900112": nil, "5900113": nil, "5900114": {"5900111"}},
			warnings: []string{twice, held},
			logged:   []string{`msg="` + held + `" series="dotnetframework 2012 r2" count=2`},
		},
		{
			name: "a release that chains to nothing beside one that does, through a title naming both",
			articles: []article{
				{month: "2026/04", name: "april-14-2026", title: title("April 14, 2026", rollup, ws2012+" and "+ws2012R2, "5900121")},
				{month: "2026/04", name: "april-14-2026-r2", title: title("April 14, 2026", rollup, ws2012R2, "5900122")},
				{month: "2026/05", name: "may-12-2026", title: title("May 12, 2026", rollup, ws2012, "5900123")},
			},
			want:     map[string][]string{"5900121": nil, "5900122": nil, "5900123": {"5900121"}},
			warnings: []string{twice, held},
			logged:   []string{`msg="` + held + `" series="dotnetframework 2012 r2" count=2`},
		},
		{
			name: "a Preview taken up by its own release's rollup of the month after",
			articles: []article{
				{month: "2026/04", name: "april-28-2026-preview", title: title("April 28, 2026", preview, ws2012, "5900061")},
				{month: "2026/05", name: "may-12-2026", title: title("May 12, 2026", rollup, ws2012, "5900062")},
				{month: "2026/05", name: "may-12-2026-r2", title: title("May 12, 2026", rollup, ws2012R2, "5900063")},
			},
			want: map[string][]string{"5900061": nil, "5900062": {"5900061"}, "5900063": nil},
		},
		{
			name: "a title naming one version twice",
			articles: []article{
				{month: "2025/09", name: "september-9-2025", title: title("September 9, 2025", cumulative, "Windows 11, version 24H2, Windows 11, version 25H2 and Microsoft server operating system 24H2", "5900071")},
				{month: "2025/10", name: "october-14-2025", title: title("October 14, 2025", cumulative, "Windows 11, version 24H2, Windows 11, version 25H2 and Microsoft server operating system 24H2", "5900072")},
			},
			want: map[string][]string{"5900071": nil, "5900072": {"5900071"}},
		},
		{
			name: "no-break spaces read as spaces",
			articles: []article{
				{month: "2026/04", name: "april-14-2026", title: title("April 14, 2026", rollup, ws2012, "5900081")},
				{month: "2026/04", name: "april-14-2026-r2", title: title("April 14, 2026", rollup, ws2012R2, "5900082")},
				{month: "2026/05", name: "may-12-2026-r2", title: "May 12,\u00a02026-Security and\u00a0Quality Rollup for .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 for\u00a0Windows Server 2012\u00a0R2 (KB5900083)"},
				{month: "2026/07", name: "july-14-2026-r2", title: "July 14, 2026-Security and Quality Rollup for .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 for Windows Server 2012 \u00a0R2 (KB5900084)"},
			},
			want: map[string][]string{"5900081": nil, "5900082": nil, "5900083": {"5900082"}, "5900084": {"5900083"}},
		},
		{
			name: "a title naming builds and no release",
			articles: []article{
				{month: "2025/09", name: "september-9-2025", title: "September 9, 2025-Cumulative Update for .NET Framework 3.5 and 4.8.1 (OS Build 26100.6584) (KB5900101)"},
				{month: "2025/10", name: "october-14-2025", title: "October 14, 2025-Cumulative Update for .NET Framework 3.5 and 4.8.1 (OS Build 26100.6899) (KB5900102)"},
			},
			want: map[string][]string{"5900101": nil, "5900102": {"5900101"}},
		},
		{
			name: "a release its OS builds chain, around an article naming none",
			articles: []article{
				{month: "2025/09", name: "september-9-2025", title: "September 9, 2025-Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2 (OS Build 26100.10001) (KB5900131)"},
				{month: "2025/10", name: "october-14-2025", title: "October 14, 2025-Cumulative Update for .NET Framework 3.5 and 4.8.1 (OS Build 26100.10002) (KB5900132)"},
				{month: "2025/11", name: "november-11-2025", title: "November 11, 2025-Cumulative Update for .NET Framework 3.5 and 4.8.1 for Windows 11, version 24H2 (OS Build 26100.10003) (KB5900133)"},
			},
			want: map[string][]string{"5900131": nil, "5900132": {"5900131"}, "5900133": {"5900132"}},
		},
		{
			name: "a series filed under its product's name alone",
			articles: []article{
				{series: "office", month: "2026/09", name: "september-8-2026", title: "September 8, 2026-Cumulative Update for Office Online Server (KB5900091)"},
				{series: "office", month: "2026/10", name: "october-13-2026", title: "October 13, 2026-Cumulative Update for Office Online Server (KB5900092)"},
			},
			want: map[string][]string{"5900091": nil, "5900092": {"5900091"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := t.TempDir()
			for _, a := range tt.articles {
				s := a.series
				if s == "" {
					s = "dotnetframework"
				}
				p := filepath.Join(args, "raw", s, filepath.FromSlash(a.month), a.name+".json")
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal("unexpected error:", err)
				}
				bs, err := json.Marshal(map[string]string{
					"url":   "https://support.microsoft.com/en-us/servicing/" + s + "/" + a.month + "/" + a.name,
					"title": a.title,
				})
				if err != nil {
					t.Fatal("unexpected error:", err)
				}
				if err := os.WriteFile(p, bs, 0o644); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}

			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			dir := t.TempDir()
			if err := servicing.Extract(args, servicing.WithDir(dir)); err != nil {
				t.Fatal("unexpected error:", err)
			}

			for _, w := range []string{unchained, twice, held} {
				want := slices.Contains(tt.warnings, w)
				if got := strings.Contains(logs.String(), w); got != want {
					t.Errorf("%q logged = %v, want %v, log:\n%s", w, got, want, logs.String())
				}
			}
			for _, l := range tt.logged {
				if !strings.Contains(logs.String(), l) {
					t.Errorf("%q not logged, log:\n%s", l, logs.String())
				}
			}

			got := make(map[string][]string, len(tt.want))
			for kbID := range tt.want {
				bs, err := os.ReadFile(filepath.Join(dir, "microsoftkb", "5900xxx", kbID+".json"))
				if err != nil {
					t.Fatal("unexpected error:", err)
				}
				var kb microsoftkbTypes.KB
				if err := json.Unmarshal(bs, &kb); err != nil {
					t.Fatal("unexpected error:", err)
				}
				var supersedes []string
				for _, s := range kb.Supersedes {
					supersedes = append(supersedes, s.KBID)
				}
				got[kbID] = supersedes
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("supersedes. (-expected +got):\n%s", diff)
			}
		})
	}
}

// A baseline that went unread leaves two hotpatches of different quarters
// looking like one, and the gap between them is all there is to tell. No
// series on record has one, so the articles here are made up: a January
// baseline and then hotpatches with no baseline after it. Two months apart is
// let through; three is a quarter, and is left unlinked and reported. A
// baseline whose date has a no-break space in it is read like any other, and
// keeps the quarters either side of it apart.
func TestExtractHotpatchGap(t *testing.T) {
	type article struct {
		name  string
		title string
	}
	tests := []struct {
		name           string
		articles       []article
		wantSupersedes []microsoftkbSupersedesTypes.Supersedes
		wantLog        bool
	}{
		{
			name: "two months apart",
			articles: []article{
				{name: "january-13-2026-baseline", title: "January 13, 2026—Hotpatch baseline for Windows 11 Enterprise"},
				{name: "february-10-2026-hotpatch-kb5900001", title: "February 10, 2026—Hotpatch KB5900001 (OS Build 26100.7781)"},
				{name: "april-14-2026-hotpatch-kb5900002", title: "April 14, 2026—Hotpatch KB5900002 (OS Build 26100.8246)"},
			},
			wantSupersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5900001"}},
		},
		{
			name: "three months apart",
			articles: []article{
				{name: "january-13-2026-baseline", title: "January 13, 2026—Hotpatch baseline for Windows 11 Enterprise"},
				{name: "february-10-2026-hotpatch-kb5900001", title: "February 10, 2026—Hotpatch KB5900001 (OS Build 26100.7781)"},
				{name: "may-12-2026-hotpatch-kb5900002", title: "May 12, 2026—Hotpatch KB5900002 (OS Build 26100.8390)"},
			},
			wantSupersedes: nil,
			wantLog:        true,
		},
		{
			name: "a baseline with a no-break space in its date",
			articles: []article{
				{name: "january-13-2026-baseline", title: "January 13, 2026—Hotpatch baseline for Windows 11 Enterprise"},
				{name: "february-10-2026-hotpatch-kb5900001", title: "February 10, 2026—Hotpatch KB5900001 (OS Build 26100.7781)"},
				{name: "april-14-2026-baseline", title: "April 14,\u00a02026—Hotpatch baseline for Windows 11 Enterprise"},
				{name: "may-12-2026-hotpatch-kb5900002", title: "May 12, 2026—Hotpatch KB5900002 (OS Build 26100.8390)"},
			},
			wantSupersedes: nil,
			wantLog:        false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := t.TempDir()
			for _, a := range tt.articles {
				p := filepath.Join(args, "raw", "os", "hotpatch", "windows-11", "2026", a.name+".json")
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal("unexpected error:", err)
				}
				bs, err := json.Marshal(map[string]string{
					"url":   "https://support.microsoft.com/en-us/servicing/os/hotpatch/windows-11/2026/" + a.name,
					"title": a.title,
				})
				if err != nil {
					t.Fatal("unexpected error:", err)
				}
				if err := os.WriteFile(p, bs, 0o644); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}

			var logs bytes.Buffer
			prev := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(prev) })

			dir := t.TempDir()
			if err := servicing.Extract(args, servicing.WithDir(dir)); err != nil {
				t.Fatal("unexpected error:", err)
			}

			bs, err := os.ReadFile(filepath.Join(dir, "microsoftkb", "5900xxx", "5900002.json"))
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			var kb microsoftkbTypes.KB
			if err := json.Unmarshal(bs, &kb); err != nil {
				t.Fatal("unexpected error:", err)
			}
			if diff := cmp.Diff(tt.wantSupersedes, kb.Supersedes); diff != "" {
				t.Errorf("supersedes. (-expected +got):\n%s", diff)
			}

			if got := strings.Contains(logs.String(), "hotpatches further apart than a quarter"); got != tt.wantLog {
				t.Errorf("warning logged = %v, want %v, log:\n%s", got, tt.wantLog, logs.String())
			}
		})
	}
}

// Until October 2019 a build line ran a monthly and an optional line, and the
// next month's update did not take up the optional one; since, it runs one.
func TestExtractCadence(t *testing.T) {
	type article struct {
		name  string
		title string
	}
	tests := []struct {
		name           string
		articles       []article
		kb             string
		wantSupersedes []microsoftkbSupersedesTypes.Supersedes
	}{
		{
			name: "before October 2019 the next month's update supersedes the monthly one alone",
			articles: []article{
				{name: "2017/06/june-13-2017-kb5900001-os-build-15063-413", title: "June 13, 2017—KB5900001 (OS Build 15063.413)"},
				{name: "2017/06/june-27-2017-kb5900002-os-build-15063-447", title: "June 27, 2017—KB5900002 (OS Build 15063.447)"},
				{name: "2017/07/july-11-2017-kb5900003-os-build-15063-483", title: "July 11, 2017—KB5900003 (OS Build 15063.483)"},
			},
			kb:             "5900003",
			wantSupersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5900001"}},
		},
		{
			name: "since October 2019 it supersedes the optional one before it",
			articles: []article{
				{name: "2019/10/october-8-2019-kb5900001-os-build-18362-418", title: "October 8, 2019—KB5900001 (OS Build 18362.418)"},
				{name: "2019/10/october-24-2019-kb5900002-os-build-18362-449", title: "October 24, 2019—KB5900002 (OS Build 18362.449)"},
				{name: "2019/11/november-12-2019-kb5900003-os-build-18362-476", title: "November 12, 2019—KB5900003 (OS Build 18362.476)"},
			},
			kb:             "5900003",
			wantSupersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5900002"}},
		},
		{
			// The September Preview is the one below it, and September's
			// cumulative update would be superseded by nothing were October's to
			// take only the Preview.
			name: "the first since October 2019 supersedes the latest of both lines",
			articles: []article{
				{name: "2019/09/september-10-2019-kb5900001-os-build-18362-356", title: "September 10, 2019—KB5900001 (OS Build 18362.356)"},
				{name: "2019/09/september-26-2019-kb5900002-os-build-18362-387", title: "September 26, 2019—KB5900002 (OS Build 18362.387)"},
				{name: "2019/10/october-8-2019-kb5900003-os-build-18362-418", title: "October 8, 2019—KB5900003 (OS Build 18362.418)"},
			},
			kb:             "5900003",
			wantSupersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5900001"}, {KBID: "5900002"}},
		},
		{
			// KB5016138 is cumulative, for ARM64-based systems only, and to be
			// installed there instead of KB5014697, which ships for ARM64 as well
			// as x64.
			name: "an out-of-band update for one architecture supersedes the security update before it",
			articles: []article{
				{name: "2022/05/may-24-2022-kb5014019-os-build-22000-708-preview", title: "May 24, 2022—KB5014019 (OS Build 22000.708) Preview"},
				{name: "2022/06/june-14-2022-kb5014697-os-build-22000-739", title: "June 14, 2022—KB5014697 (OS Build 22000.739)"},
				{name: "2022/06/june-20-2022-kb5016138-os-build-22000-740-out-of-band", title: "June 20, 2022—KB5016138 (OS Build 22000.740) Out-of-band"},
				{name: "2022/06/june-23-2022-kb5014668-os-build-22000-778-preview", title: "June 23, 2022—KB5014668 (OS Build 22000.778) Preview"},
			},
			kb:             "5016138",
			wantSupersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5014697"}},
		},
		{
			// KB3200970 was 14393.447 on November 8th, 2016 and 14393.448 the
			// day after. Taken a second time on the optional line, it would
			// supersede October's optional release and be superseded by
			// December's.
			name: "a KB released again on another date keeps its first place",
			articles: []article{
				{name: "2016/10/october-27-2016-kb5900001-os-build-14393-351", title: "October 27, 2016—KB5900001 (OS Build 14393.351)"},
				{name: "2016/11/november-8-2016-kb5900002-os-build-14393-447", title: "November 8, 2016—KB5900002 (OS Build 14393.447)"},
				{name: "2016/11/november-9-2016-kb5900002-os-build-14393-448", title: "November 9, 2016—KB5900002 (OS Build 14393.448)"},
				{name: "2016/12/december-9-2016-kb5900003-os-build-14393-479", title: "December 9, 2016—KB5900003 (OS Build 14393.479)"},
			},
			kb:             "5900003",
			wantSupersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5900001"}},
		},
		{
			// Taken again past KB5900002, KB5900001 would supersede it and be
			// superseded by it.
			name: "a KB listed again past another update is not chained there",
			articles: []article{
				{name: "2020/01/january-14-2020-kb5900000-os-build-18362-592", title: "January 14, 2020—KB5900000 (OS Build 18362.592)"},
				{name: "2020/02/february-11-2020-kb5900001-os-build-18362-657", title: "February 11, 2020—KB5900001 (OS Build 18362.657)"},
				{name: "2020/02/february-27-2020-kb5900002-os-build-18362-693", title: "February 27, 2020—KB5900002 (OS Build 18362.693)"},
				{name: "2020/03/march-10-2020-kb5900001-os-build-18362-720", title: "March 10, 2020—KB5900001 (OS Build 18362.720)"},
			},
			kb:             "5900001",
			wantSupersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5900000"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := t.TempDir()
			for _, a := range tt.articles {
				p := filepath.Join(args, "raw", "os", "windows-10", fmt.Sprintf("%s.json", a.name))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal("unexpected error:", err)
				}
				bs, err := json.Marshal(map[string]string{
					"url":   fmt.Sprintf("https://support.microsoft.com/en-us/servicing/os/windows-10/%s", a.name),
					"title": a.title,
				})
				if err != nil {
					t.Fatal("unexpected error:", err)
				}
				if err := os.WriteFile(p, bs, 0o644); err != nil {
					t.Fatal("unexpected error:", err)
				}
			}

			dir := t.TempDir()
			if err := servicing.Extract(args, servicing.WithDir(dir)); err != nil {
				t.Fatal("unexpected error:", err)
			}

			bs, err := os.ReadFile(filepath.Join(dir, "microsoftkb", fmt.Sprintf("%sxxx", tt.kb[:len(tt.kb)-3]), fmt.Sprintf("%s.json", tt.kb)))
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			var kb microsoftkbTypes.KB
			if err := json.Unmarshal(bs, &kb); err != nil {
				t.Fatal("unexpected error:", err)
			}
			if diff := cmp.Diff(tt.wantSupersedes, kb.Supersedes); diff != "" {
				t.Errorf("supersedes. (-expected +got):\n%s", diff)
			}
		})
	}
}
