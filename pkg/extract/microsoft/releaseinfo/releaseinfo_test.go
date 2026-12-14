package releaseinfo_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/microsoft/releaseinfo"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
	fetchReleaseinfo "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/releaseinfo"
)

// The fixtures are the tables as fetched, chosen for what decides a chain.
//
// Windows 10 1507 is one month written out in full: A on the 5th, B on the
// 11th, OOB on the 14th, C on the 18th, D on the 27th, then the B of September.
// Microsoft's revisions run straight through the six, .16413 to .16487, so
// ordering by revision alone threads them into one line and has the September
// security update replacing an August preview that nothing ever took up. Split
// by the letter it is two: .16430 to .16487, and .16413 to .16433 to .16445 to
// .16463.
//
// 1709 is January 2018, where the security update shipped on the 3rd rather
// than on a second Tuesday, and two out-of-band releases and a preview followed
// it at revisions above it. Asking the calendar which line the 3rd belongs to
// puts the month's security update among the optional ones and leaves the
// December one superseded by a preview; asking Microsoft puts it where it
// belongs.
//
// Windows 11 24H2 and Windows Server 2025 are both 26100, and neither their
// release histories nor their hotpatch calendars have anything to do with each
// other. KB5121003 is 26100.9168 on one page while KB5120233 is 26100.33296 on
// the other, so a chain keyed on the build alone would have each superseding the
// other's updates.
//
// The Server hotpatch calendar shares KB5094125 with its release history, being
// the June baseline and the June cumulative update at once. It is chained as
// both: it supersedes April's out-of-band update, the cumulative update below
// it, on the one line, and May's hotpatch on the other, as the next baseline
// after it.
//
// April's baseline does not supersede May's hotpatch, nor January's February's
// on Windows 11, nor August 2024's September's on Windows Server 2022. A
// hotpatch installs on top of its baseline rather than in place of it, so the
// quarter's hotpatch line runs from its first hotpatch to its last and on into
// the next baseline, which restarts it.
//
// Server 2025 also runs an optional line through the same builds, and it is not
// the hotpatch one. KB5091157 is .32698, between April's baseline at .32690 and
// May's hotpatch at .32772, so a chain that took "not the second Tuesday" for
// one line would splice an out-of-band cumulative update into the middle of a
// hotpatch quarter. Its predecessor is January's out-of-band release, 462
// revisions below it, and June's cumulative update supersedes it.
//
// The Server 2025 RTM row names no KB, being the release rather than an update
// to it. Rows like that are not the hotpatch calendars' alone.
//
// KB3185611 and KB3193821 are both 10240.17113, a week apart under one B, so
// the revision cannot order them and the release date does. The KB numbers run
// the same way here, as they do in all five pairs of this kind on the pages, so
// the fixture cannot tell the date from the number falling back behind it.
// KB5061977 is on the Windows 11 and the Windows Server page alike, and its
// record carries both pages as its raws.
//
// KB5101684 and KB5121767 are the pair whose KB numbers run backwards against
// their builds -- the July 28th preview at .8973 supersedes the July 18th
// out-of-band at .8894 -- so a chain that fell back on the number would invert
// them.
//
// The monthly and the optional lines are one since October 2019, so KB5121767,
// out-of-band at .8894, supersedes July's security update KB5101650 below it,
// and the preview after it is superseded by August's KB5121003. 1709's January
// 2018 is before then, and its two lines stay apart.
//
// One hotpatch row names no KB, being a month the calendar has reached and
// Microsoft has not shipped; one carries a cell more than its header names; one
// carries an asterisk after its cadence letter. None of the three is an update
// that can be dropped for being oddly written.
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
		{
			// A hotpatch calendar is named after the release history covering
			// its build. Without one, that history is gone from the page, and
			// its KBs would be written unnamed and off their monthly chain.
			name:     "hotpatch calendar without its release history",
			args:     "./testdata/fixtures/hotpatch-without-history",
			hasError: true,
		},
		{
			// A history's label is the only thing naming its release. One that
			// names another build than its rows would name every KB after the
			// wrong release.
			name:     "release history labelled with another build",
			args:     "./testdata/fixtures/label-mismatch",
			hasError: true,
		},
		{
			// A hotpatch calendar whose Type column is renamed reads as a
			// history, which would chain its hotpatches across the baselines
			// between them. Its "Calendar year" label names no build, and that stops it.
			name:     "hotpatch calendar without its Type column",
			args:     "./testdata/fixtures/type-renamed",
			hasError: true,
		},
		{
			// A hotpatch links from those of the month before, so a calendar
			// row whose date cannot be read cannot be placed.
			name:     "hotpatch calendar row without its date",
			args:     "./testdata/fixtures/hotpatch-without-date",
			hasError: true,
		},
		{
			// A baseline dropped for its build would chain the hotpatches
			// either side of it into one quarter.
			name:     "hotpatch calendar row without its build",
			args:     "./testdata/fixtures/hotpatch-without-build",
			hasError: true,
		},
		{
			// A calendar whose date column is renamed cannot be read. Skipping
			// it while the other tables read fine would drop its KBs, and with
			// them the baselines that keep its hotpatches apart.
			name:     "hotpatch calendar with a renamed column",
			args:     "./testdata/fixtures/hotpatch-column-renamed",
			hasError: true,
		},
		{
			// A history whose Build column is renamed cannot be read either, and
			// skipping it would drop its release from a run that otherwise reads
			// fine.
			name:     "release history with a renamed column",
			args:     "./testdata/fixtures/history-column-renamed",
			hasError: true,
		},
		{
			// Its KB column renamed, a history lacks what used to tell an
			// update table from a lifecycle one, and would be skipped as the
			// latter while 1709 reads fine, dropping every 1507 KB.
			name:     "release history with its KB column renamed",
			args:     "./testdata/fixtures/kb-column-renamed",
			hasError: true,
		},
		{
			// July's KB listed again at a build past August's would have it and
			// August's superseding each other.
			name:     "KB listed twice on one line",
			args:     "./testdata/fixtures/duplicate-kb",
			hasError: true,
		},
		{
			// Every row of one page skipped, here for every KB cell left empty
			// as for a month not shipped yet, reads as no updates from it while
			// the other pages read fine. That is not a dataset to replace the last one with.
			name:     "no update read",
			args:     "./testdata/fixtures/no-update",
			hasError: true,
		},
		{
			// Fetch stores all three pages. One gone from the raw tree reads as
			// nothing, and the other two would replace the dataset with a smaller
			// one.
			name:     "a page missing from the raw tree",
			args:     "./testdata/fixtures/page-missing",
			hasError: true,
		},
		{
			// A KB cell that is not empty but not "KB<number>" is a restyled KB,
			// not an unshipped month. Here it is a calendar baseline, whose loss
			// would chain the hotpatches either side of it together.
			name:     "KB cell restyled to the bare number",
			args:     "./testdata/fixtures/kb-restyled",
			hasError: true,
		},
		{
			// A row a cell short of its header fails the run. Here the June
			// baseline lacks its KB cell, which would otherwise read as
			// unshipped and lose the quarter boundary it marks.
			name:     "row shorter than its header",
			args:     "./testdata/fixtures/kb-cell-missing",
			hasError: true,
		},
		{
			// A history row without a date only loses its tiebreak: KB3193821
			// and KB3185611 share 10240.17113, and the KB number orders them as
			// their dates do.
			name: "release history row without its date",
			args: "./testdata/fixtures/history-without-date",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			// A run that fails leaves the last good output where it was.
			sentinel := filepath.Join(dir, "sentinel")
			if err := os.WriteFile(sentinel, nil, 0666); err != nil {
				t.Fatalf("write %s: %v", sentinel, err)
			}
			err := releaseinfo.Extract(tt.args, releaseinfo.WithDir(dir))
			switch {
			case err != nil && !tt.hasError:
				t.Error("unexpected error:", err)
			case err == nil && tt.hasError:
				t.Error("expected error has not occurred")
			case err != nil && tt.hasError:
				if _, err := os.Stat(sentinel); err != nil {
					t.Errorf("unexpected output cleared on error: %v", err)
				}
				return
			default:
				if err := utiltest.Diff(filepath.Join("testdata", "golden"), dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

// The release name is what a KB record says it is for, and the label it is read
// off is written two ways: Windows Server names its product in full, Windows 10
// and 11 say only the version and leave the product to the page. A hotpatch
// calendar names neither, being filed under the year.
func TestRelease(t *testing.T) {
	tests := []struct {
		name  string
		page  string
		label string
		want  string
	}{
		{
			name:  "a Windows 10 label leaves the product to the page",
			page:  "windows-10",
			label: "Version 22H2 (OS build 19045)",
			want:  "Windows 10 Version 22H2",
		},
		{
			name:  "as does a Windows 11 one",
			page:  "windows-11",
			label: "Version 24H2 (OS build 26100)",
			want:  "Windows 11 Version 24H2",
		},
		{
			name:  "the first release of all carries a parenthesis of its own",
			page:  "windows-10",
			label: "Version 1507 (RTM) (OS build 10240)",
			want:  "Windows 10 Version 1507 (RTM)",
		},
		{
			name:  "a Windows Server label names its product in full",
			page:  "windows-server",
			label: "Windows Server 2016 (OS build 14393)",
			want:  "Windows Server 2016",
		},
		{
			name:  "a hotpatch calendar names no release",
			page:  "windows-server",
			label: "Calendar year 2026",
			want:  "Calendar year 2026",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(tt.want, releaseinfo.Release(tt.page, tt.label)); diff != "" {
				t.Errorf("release(). (-expected +got):\n%s", diff)
			}
		})
	}
}

// The pages give every pair of updates sharing a revision a later date to the
// higher KB number, so the fixtures cannot tell the date deciding from the
// number falling back behind it. These pairs run the number against the date.
func TestChain(t *testing.T) {
	tests := []struct {
		name string
		us   []releaseinfo.Update
		want map[string][]string
	}{
		{
			name: "the later date supersedes at a shared revision, whatever the KB numbers say",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000001": {"5000002"}},
		},
		{
			name: "the KB number decides only where the date ties as well",
			us: []releaseinfo.Update{
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000002": {"5000001"}},
		},
		{
			// A date that could not be read is no date, not the oldest: read as
			// the zero time it would put KB5000002 first whatever it was.
			name: "a date that could not be read leaves a shared revision to the KB number",
			us: []releaseinfo.Update{
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Time{},
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000002": {"5000001"}},
		},
		{
			name: "a KB listed again at the next build does not supersede itself",
			us: []releaseinfo.Update{
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    102,
					Date:        time.Date(2026, time.January, 15, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    101,
					Date:        time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000003": {"5000001"}},
		},
		{
			name: "an out-of-band hotpatch takes its month's monthly edge and is superseded by no hotpatch, and the next baseline supersedes both and restarts the line",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 13, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    200,
					Date:        time.Date(2026, time.February, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    300,
					Date:        time.Date(2026, time.March, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000004",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    310,
					Date:        time.Date(2026, time.March, 13, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000005",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    400,
					Date:        time.Date(2026, time.April, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000006",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    500,
					Date:        time.Date(2026, time.May, 12, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000003": {"5000002"}, "5000004": {"5000002"}, "5000005": {"5000003", "5000004"}},
		},
		{
			// January's out-of-band hotpatch is superseded by no hotpatch, and
			// February's monthly one by March's: the April baseline takes
			// March's two and January's, and not February's again.
			name: "the next baseline supersedes the last month's monthly hotpatches and every out-of-band one of the quarter",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 13, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    110,
					Date:        time.Date(2026, time.January, 17, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    200,
					Date:        time.Date(2026, time.February, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000004",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    300,
					Date:        time.Date(2026, time.March, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000005",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    310,
					Date:        time.Date(2026, time.March, 13, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000006",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    400,
					Date:        time.Date(2026, time.April, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000007",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    500,
					Date:        time.Date(2026, time.May, 12, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000004": {"5000003"}, "5000005": {"5000003"}, "5000006": {"5000004", "5000002", "5000005"}},
		},
		{
			name: "an out-of-band hotpatch in its baseline's month supersedes nothing, nor is chained into",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 13, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    110,
					Date:        time.Date(2026, time.January, 17, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    200,
					Date:        time.Date(2026, time.February, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{},
		},
		{
			name: "two monthly hotpatches of one month are both superseded and neither supersedes the other",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 13, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    200,
					Date:        time.Date(2026, time.February, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    300,
					Date:        time.Date(2026, time.March, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000004",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    305,
					Date:        time.Date(2026, time.March, 12, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000005",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    310,
					Date:        time.Date(2026, time.March, 13, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000006",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    400,
					Date:        time.Date(2026, time.April, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000003": {"5000002"}, "5000004": {"5000002"}, "5000005": {"5000002"}, "5000006": {"5000004", "5000003"}},
		},
		{
			// The Windows Server calendar served after August 2026 still had July
			// as a hotpatch built below the June baseline. Walked by revision,
			// July sorts ahead of June: it is chained to May across the baseline,
			// and the baseline's reset drops it from August's predecessors.
			name: "a hotpatch built below a baseline released before it is left off the line",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    200,
					Date:        time.Date(2026, time.May, 12, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    300,
					Date:        time.Date(2026, time.June, 9, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    250,
					Date:        time.Date(2026, time.July, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000004",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    350,
					Date:        time.Date(2026, time.August, 11, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000005",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    400,
					Date:        time.Date(2026, time.September, 8, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000002": {"5000001"}, "5000005": {"5000004"}},
		},
		{
			// June's baseline is left off the line, but July is built on it, not
			// on May's hotpatch.
			name: "a baseline built below the update before it still closes the quarter",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    300,
					Date:        time.Date(2026, time.May, 12, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    250,
					Date:        time.Date(2026, time.June, 9, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    350,
					Date:        time.Date(2026, time.July, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{},
		},
		{
			// June's baseline is left off the line, and May's out-of-band
			// hotpatch, standing when it came, is its to replace, not
			// September's.
			name: "a baseline built below the update before it takes the quarter's out-of-band hotpatches with it",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    310,
					Date:        time.Date(2026, time.May, 20, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    250,
					Date:        time.Date(2026, time.June, 9, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    350,
					Date:        time.Date(2026, time.July, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000004",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    400,
					Date:        time.Date(2026, time.September, 8, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000004": {"5000003"}},
		},
		{
			// A baseline released after its month's hotpatch is the last thing
			// to supersede that hotpatch.
			name: "a baseline supersedes the monthly hotpatch of its own month",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    300,
					Date:        time.Date(2026, time.March, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    350,
					Date:        time.Date(2026, time.April, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    400,
					Date:        time.Date(2026, time.April, 21, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000002": {"5000001"}, "5000003": {"5000002"}},
		},
		{
			// A Type isBaseline does not know is read as a baseline, but what
			// the row is is not known, so it restarts the line without being
			// taken to replace the hotpatches before it.
			name: "a row of a Type not known restarts the line and replaces nothing",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.February, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    200,
					Date:        time.Date(2026, time.March, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    210,
					Date:        time.Date(2026, time.March, 13, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000004",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    300,
					Date:        time.Date(2026, time.April, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    true,
					UnknownType: true,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5000005",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    350,
					Date:        time.Date(2026, time.May, 12, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    true,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5000002": {"5000001"}, "5000003": {"5000001"}},
		},
		{
			// KB4073290 is for x64-based systems and KB4073291 for x86-based ones.
			name: "updates shipped side by side for different architectures share their place",
			us: []releaseinfo.Update{
				{
					KBID:        "4051963",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    100,
					Date:        time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					Letter:      "D",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "4073290",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    101,
					Date:        time.Date(2026, time.January, 17, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "4073291",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    102,
					Date:        time.Date(2026, time.January, 18, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "4058258",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 24H2",
					Major:       26100,
					Revision:    103,
					Date:        time.Date(2026, time.January, 31, 0, 0, 0, 0, time.UTC),
					Letter:      "D",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"4073290": {"4051963"}, "4073291": {"4051963"}, "4058258": {"4073290", "4073291"}},
		},
		{
			name: "since October 2019 the monthly and the optional lines are one",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 1903",
					Major:       18362,
					Revision:    100,
					Date:        time.Date(2019, time.October, 8, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 1903",
					Major:       18362,
					Revision:    101,
					Date:        time.Date(2019, time.October, 24, 0, 0, 0, 0, time.UTC),
					Letter:      "D",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 1903",
					Major:       18362,
					Revision:    102,
					Date:        time.Date(2019, time.November, 12, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
			},
			want: map[string][]string{"5000002": {"5000001"}, "5000003": {"5000002"}},
		},
		{
			// Before October 2019 the next month's update did not take up an optional
			// one.
			name: "before October 2019 the monthly and the optional lines stay apart",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 1903",
					Major:       18362,
					Revision:    100,
					Date:        time.Date(2018, time.January, 9, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 1903",
					Major:       18362,
					Revision:    101,
					Date:        time.Date(2018, time.January, 23, 0, 0, 0, 0, time.UTC),
					Letter:      "C",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 1903",
					Major:       18362,
					Revision:    102,
					Date:        time.Date(2018, time.February, 13, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000004",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 1903",
					Major:       18362,
					Revision:    103,
					Date:        time.Date(2018, time.February, 27, 0, 0, 0, 0, time.UTC),
					Letter:      "C",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
			},
			want: map[string][]string{"5000003": {"5000001"}, "5000004": {"5000002"}},
		},
		{
			// The September preview is the latest update below October's, and September's
			// security update would be superseded by nothing were October's to take
			// only the preview.
			name: "the first update since October 2019 supersedes the latest of both lines",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 1903",
					Major:       18362,
					Revision:    100,
					Date:        time.Date(2019, time.September, 10, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 1903",
					Major:       18362,
					Revision:    101,
					Date:        time.Date(2019, time.September, 24, 0, 0, 0, 0, time.UTC),
					Letter:      "C",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000003",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 1903",
					Major:       18362,
					Revision:    102,
					Date:        time.Date(2019, time.October, 8, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
			},
			want: map[string][]string{"5000003": {"5000001", "5000002"}},
		},
		{
			// KB5016138, filed under OOB, is cumulative, for ARM64-based systems
			// only, and installed there instead of KB5014697, filed under B,
			// which ships for ARM64 as well as x64.
			name: "an out-of-band update for one architecture supersedes the security update before it",
			us: []releaseinfo.Update{
				{
					KBID:        "5014019",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 21H2",
					Major:       22000,
					Revision:    708,
					Date:        time.Date(2022, time.May, 24, 0, 0, 0, 0, time.UTC),
					Letter:      "D",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5014697",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 21H2",
					Major:       22000,
					Revision:    739,
					Date:        time.Date(2022, time.June, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5016138",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 21H2",
					Major:       22000,
					Revision:    740,
					Date:        time.Date(2022, time.June, 20, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
				{
					KBID:        "5014668",
					URL:         "",
					Page:        "windows-11",
					Release:     "Windows 11 Version 21H2",
					Major:       22000,
					Revision:    778,
					Date:        time.Date(2022, time.June, 23, 0, 0, 0, 0, time.UTC),
					Letter:      "D",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-11.json",
				},
			},
			want: map[string][]string{"5014697": {"5014019"}, "5016138": {"5014697"}, "5014668": {"5016138"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kbs, err := releaseinfo.Chain(tt.us)
			if err != nil {
				t.Fatalf("chain(). unexpected error: %v", err)
			}
			got := make(map[string][]string)
			for _, kb := range kbs {
				for _, s := range kb.Supersedes {
					got[kb.KBID] = append(got[kb.KBID], s.KBID)
				}
				for _, s := range kb.SupersededBy {
					if s.KBID == kb.KBID {
						t.Errorf("chain(). KB%s is superseded by itself", kb.KBID)
					}
				}
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("chain(). (-expected +got):\n%s", diff)
			}
		})
	}
}

// A hotpatch calendar's Type is read as a baseline unless it says Hotpatch:
// taking a baseline for a hotpatch would join the quarters either side of it.
// One it does not know is reported as such.
func TestIsBaseline(t *testing.T) {
	tests := []struct {
		name      string
		typ       string
		want      bool
		wantKnown bool
	}{
		{
			name:      "a baseline",
			typ:       "Baseline (Restart)",
			want:      true,
			wantKnown: true,
		},
		{
			name:      "a hotpatch",
			typ:       "Hotpatch",
			want:      false,
			wantKnown: true,
		},
		{
			name:      "a Type this does not know is read as a baseline",
			typ:       "Hotpatch (Restart)",
			want:      true,
			wantKnown: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			table := fetchReleaseinfo.Table{Header: []string{"Type", "KB article"}}
			row := []fetchReleaseinfo.Cell{{Text: tt.typ}, {Text: "KB5000001"}}
			got, known := releaseinfo.IsBaseline(table, row, "raw/windows-server.json", "5000001")
			if got != tt.want || known != tt.wantKnown {
				t.Errorf("isBaseline(). expected: %v, %v, actual: %v, %v", tt.want, tt.wantKnown, got, known)
			}
		})
	}
}

// A KB on two pages takes its link from whichever page has one.
func TestChainURL(t *testing.T) {
	kbs, err := releaseinfo.Chain([]releaseinfo.Update{
		{
			KBID:        "5000001",
			URL:         "",
			Page:        "windows-11",
			Release:     "Windows 11 Version 24H2",
			Major:       26100,
			Revision:    100,
			Date:        time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
			Letter:      "B",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-11.json",
		},
		{
			KBID:        "5000001",
			URL:         "https://support.microsoft.com/help/5000001",
			Page:        "windows-server",
			Release:     "Windows Server 2025",
			Major:       26100,
			Revision:    100,
			Date:        time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
			Letter:      "B",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-server.json",
		},
	})
	if err != nil {
		t.Fatalf("chain(). unexpected error: %v", err)
	}
	if len(kbs) != 1 || kbs[0].URL != "https://support.microsoft.com/help/5000001" {
		t.Errorf("chain(). expected: one KB linked to %q, actual: %+v", "https://support.microsoft.com/help/5000001", kbs)
	}
}

// Updates of one parallel group with another between them cannot share a place.
func TestChainParallelApart(t *testing.T) {
	if _, err := releaseinfo.Chain([]releaseinfo.Update{
		{
			KBID:        "4073290",
			URL:         "",
			Page:        "windows-11",
			Release:     "Windows 11 Version 24H2",
			Major:       26100,
			Revision:    101,
			Date:        time.Date(2018, time.January, 17, 0, 0, 0, 0, time.UTC),
			Letter:      "OOB",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-11.json",
		},
		{
			KBID:        "5000001",
			URL:         "",
			Page:        "windows-11",
			Release:     "Windows 11 Version 24H2",
			Major:       26100,
			Revision:    102,
			Date:        time.Date(2018, time.January, 17, 0, 0, 0, 0, time.UTC),
			Letter:      "OOB",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-11.json",
		},
		{
			KBID:        "4073291",
			URL:         "",
			Page:        "windows-11",
			Release:     "Windows 11 Version 24H2",
			Major:       26100,
			Revision:    103,
			Date:        time.Date(2018, time.January, 18, 0, 0, 0, 0, time.UTC),
			Letter:      "OOB",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-11.json",
		},
	}); err == nil {
		t.Error("chain(). expected error has not occurred")
	}
}

// Since October 2019 a KB listed again with an update of the other line
// between would supersede and be superseded by that update at once.
func TestChainListedAgainAcrossLines(t *testing.T) {
	if _, err := releaseinfo.Chain([]releaseinfo.Update{
		{
			KBID:        "5000001",
			URL:         "",
			Page:        "windows-10",
			Release:     "Windows 10 Version 1903",
			Major:       18362,
			Revision:    100,
			Date:        time.Date(2026, time.January, 13, 0, 0, 0, 0, time.UTC),
			Letter:      "B",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-10.json",
		},
		{
			KBID:        "5000002",
			URL:         "",
			Page:        "windows-10",
			Release:     "Windows 10 Version 1903",
			Major:       18362,
			Revision:    101,
			Date:        time.Date(2026, time.January, 27, 0, 0, 0, 0, time.UTC),
			Letter:      "D",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-10.json",
		},
		{
			KBID:        "5000001",
			URL:         "",
			Page:        "windows-10",
			Release:     "Windows 10 Version 1903",
			Major:       18362,
			Revision:    102,
			Date:        time.Date(2026, time.February, 10, 0, 0, 0, 0, time.UTC),
			Letter:      "B",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-10.json",
		},
	}); err == nil {
		t.Error("chain(). expected error has not occurred")
	}
}

// Three updates at one build, one of them with no date, are ordered the same
// whatever order the rows come in: by date pair by pair they would form a ring,
// KB5000001 before KB5000002 and KB5000002 before KB5000003 by number but
// KB5000003 before KB5000001 by date.
func TestChainOrderOneBuildUndated(t *testing.T) {
	us := []releaseinfo.Update{
		{
			KBID:        "5000002",
			URL:         "",
			Page:        "windows-10",
			Release:     "Windows 10 Version 1607",
			Major:       14393,
			Revision:    100,
			Date:        time.Time{},
			Letter:      "B",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-10.json",
		},
		{
			KBID:        "5000001",
			URL:         "",
			Page:        "windows-10",
			Release:     "Windows 10 Version 1607",
			Major:       14393,
			Revision:    100,
			Date:        time.Date(2016, time.September, 2, 0, 0, 0, 0, time.UTC),
			Letter:      "B",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-10.json",
		},
		{
			KBID:        "5000003",
			URL:         "",
			Page:        "windows-10",
			Release:     "Windows 10 Version 1607",
			Major:       14393,
			Revision:    100,
			Date:        time.Date(2016, time.September, 1, 0, 0, 0, 0, time.UTC),
			Letter:      "B",
			Hotpatch:    false,
			Baseline:    false,
			UnknownType: false,
			Raw:         "windows-10.json",
		},
	}
	want := map[string][]string{"5000002": {"5000001"}, "5000003": {"5000002"}}

	for _, perm := range [][3]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}} {
		t.Run(fmt.Sprintf("%v", perm), func(t *testing.T) {
			kbs, err := releaseinfo.Chain([]releaseinfo.Update{us[perm[0]], us[perm[1]], us[perm[2]]})
			if err != nil {
				t.Fatalf("chain(). unexpected error: %v", err)
			}
			got := make(map[string][]string)
			for _, kb := range kbs {
				for _, s := range kb.Supersedes {
					got[kb.KBID] = append(got[kb.KBID], s.KBID)
				}
			}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("chain(). (-expected +got):\n%s", diff)
			}
		})
	}
}

// An update with no date moves only its own line, so a KB listed again past one
// of the other line can still find its first place among those it links from.
// Taken as it is, it would supersede that update and be superseded by it.
func TestChainListedAgainPastUndated(t *testing.T) {
	tests := []struct {
		name string
		us   []releaseinfo.Update
	}{
		{
			name: "listed again with a date",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 22H2",
					Major:       19045,
					Revision:    100,
					Date:        time.Date(2020, time.January, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 22H2",
					Major:       19045,
					Revision:    110,
					Date:        time.Time{},
					Letter:      "D",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 22H2",
					Major:       19045,
					Revision:    120,
					Date:        time.Date(2020, time.January, 20, 0, 0, 0, 0, time.UTC),
					Letter:      "OOB",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
			},
		},
		{
			name: "listed again with no date",
			us: []releaseinfo.Update{
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 22H2",
					Major:       19045,
					Revision:    100,
					Date:        time.Date(2020, time.January, 14, 0, 0, 0, 0, time.UTC),
					Letter:      "B",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000002",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 22H2",
					Major:       19045,
					Revision:    110,
					Date:        time.Time{},
					Letter:      "D",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
				{
					KBID:        "5000001",
					URL:         "",
					Page:        "windows-10",
					Release:     "Windows 10 Version 22H2",
					Major:       19045,
					Revision:    120,
					Date:        time.Time{},
					Letter:      "OOB",
					Hotpatch:    false,
					Baseline:    false,
					UnknownType: false,
					Raw:         "windows-10.json",
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := releaseinfo.Chain(tt.us); err == nil {
				t.Error("chain(). expected error has not occurred")
			}
		})
	}
}
