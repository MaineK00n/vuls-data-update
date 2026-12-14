// Package releaseinfo extracts supersedence from Microsoft's Windows
// release-information tables.
//
// The tables carry no supersedence of their own. What they carry is a release's
// whole update history in one place, and in columns rather than in prose: the OS
// build, the availability date, the release-cadence letter and the KB. The order
// of that history is the supersedence, and reading it out is this package's job.
//
// The order is the build number, within one release line. Revision order is
// supersedence -- a cumulative update at .8973 contains .8894 -- and the date is
// only a tiebreaker, for the four occasions Microsoft has shipped one build twice
// on one line: 10240.17113 and 14393.187 (both B, September 2016, the latter on
// the Windows 10 and Windows Server pages alike), 10240.17741 (OOB, January
// 2018) and 15063.936 (OOB and C, February and March 2018).
//
// Three things decide which line an update belongs to, and all three are needed:
//
//   - The page. A build number is not unique across products: 26100 is Windows
//     Server 2025 on one page and Windows 11 24H2 on another. The two share KBs
//     -- 30 of them, KB5061977 and KB5070881 among them -- but not the rows
//     around them: the Server 2025 history lists no D previews, so its optional
//     line is out-of-band only, and KB5061977 (May 2025 OOB) is followed by
//     KB5058499 (May 2025 D) on the Windows 11 page and by KB5064489 (July 2025
//     OOB) on the Server one. Each page's line is right for its product, and
//     the record carries both edges. Keyed on the build alone the two would
//     interleave into one chain neither page lists.
//
//   - The build's major part, which is the release: an update to 22621 has
//     nothing to do with one to 26100.
//
//   - The cadence letter, until October 2019. B is the second Tuesday; C and D
//     are the optional previews of the weeks after it, and OOB is out-of-band.
//     Until then a build line ran two lines at once: B was what the following
//     month built on, and the optional releases carried the same fixes to the
//     same build without the next month's update ever taking them up. Since
//     then it runs one, and every update supersedes the one before it by
//     revision, whatever its letter.
//
//     The Update Catalog records both. Taking every pair of updates adjacent by
//     revision on one build line of these pages (2026-12-03) whose letters
//     differ, B next to C, D or OOB, and looking the two up in it, it records
//     the newer replacing the older for 3 of the 65 released before 2019-05,
//     none of them on 15063, 16299 or 17134, and for 394 of the 405 released
//     from 2019-10, on all 18 builds from 14393 to 28000 -- KB5132061 (2026-11
//     B) replacing KB5127936 (2026-10 D) and KB5134133 (2026-10 OOB) as well as
//     KB5127648 (2026-10 B). It records none of the other 11 the other way
//     round. It holds both KBs of no such pair released from 2019-05 to
//     2019-09, so the change is somewhere in those months; October is the
//     first it shows, and the date an update was released decides how it is
//     chained. The Catalog drops these edges as it expires the KBs, which is
//     why this source carries them.
//
// Before October 2019 the servicing source tells the two lines apart by asking
// whether the release date falls on a second Tuesday, which is a reading of
// the calendar rather than of what Microsoft said. Over the 1,944 rows these
// three pages carry, the letter and the calendar disagree 18 times: twelve B
// releases did not ship on a second Tuesday, and three D and three OOB releases
// did. Reading the letter puts all eighteen on the line Microsoft filed them
// under.
//
// A and E appear seven times between them, first-week and fifth-week releases
// from 2015 and 2016, and none of the seven is a second Tuesday. They are
// optional releases and are treated as such, which is also what an unrecognised
// letter is treated as: a new letter is far likelier to be another optional
// cadence than a second security line, and mistaking one for B would put a
// stranger into the chain the rest of the estate is measured against, where
// mistaking B for one leaves an update chained to nothing.
//
// Hotpatch updates are a line of their own and are never mixed with the
// cumulative ones. A hotpatch quarter opens with a Baseline (Restart) and runs
// two hotpatch months on top of it before the next baseline rebases it, so the
// hotpatch of one month does not supersede the cumulative update of that month,
// and of the cumulative updates after it only the next baseline supersedes it.
// The baseline belongs to the cumulative line: Microsoft ships it as that
// month's ordinary cumulative update, so its KB appears in both tables -- 22
// of the 54 hotpatch KBs on the Windows Server page -- and it is chained there,
// from the cumulative update before it to the one after.
//
// Supersedence here is replacement, as it is in the Update Catalog: an update
// supersedes another when installing it leaves the other unneeded. It is not
// containment. A hotpatch carries its baseline's fixes, but it does not replace
// the baseline -- it installs only on top of it, and the baseline stays -- so
// no edge runs from a baseline into a hotpatch. Reading it as containment
// would not even be safe: a hotpatch is not the security content of its
// month's cumulative update, the November 2022 one having shipped without the
// fix for CVE-2022-37966 because that fix could not be hotpatched.
//
// The hotpatch line runs from one hotpatch to the next within a quarter, as
// the servicing extractor chains the same series. An out-of-band hotpatch
// takes the edge its month's monthly one would and is superseded by no
// hotpatch, again as servicing has it: cvrf names the hotpatch before the
// month's monthly one as its predecessor, and none for the hotpatch after it.
//
// The line ends at the next baseline, which replaces what the quarter left
// standing -- the monthly hotpatches of its last month and every out-of-band
// one -- and restarts the line. No source records that edge: cvrf names only
// the cumulative update before a baseline as its predecessor, and the Update
// Catalog has no hotpatch in it. It is read from what Microsoft says of the
// two. A hotpatch "maintains parity with the content of security updates
// issued to in the regular non-Hotpatch Windows update channel", a baseline
// includes "all the updates in a comparable Latest Cumulative Update for that
// month" (both from learn.microsoft.com/windows-server/get-started/hotpatch),
// and those "supersede the previous month's updates" (from
// learn.microsoft.com/windows/deployment/windows-autopatch/manage/windows-autopatch-hotpatch-updates).
// Installing the baseline restarts the device onto it, so the hotpatches
// before it are no longer needed, which is replacement; it is also what
// leaves a fix that could not be hotpatched met on a hotpatch device.
//
// A table has no column for the architecture, so two updates Microsoft shipped
// side by side for different ones are ordered by their builds and the later
// made to replace the earlier, which it cannot. parallelUpdates names them. An
// update shipped for fewer architectures than the one before it still replaces
// it on those it ships for, and the next update for all of them reaches the
// earlier one through it, so that edge is kept.
//
// Rows naming no KB are the months a calendar has reached but Microsoft has not
// shipped yet, and are skipped.
package releaseinfo

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/errors"

	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	repositoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource/repository"
	microsoftkbTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb"
	microsoftkbSupersededByTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb/supersededby"
	microsoftkbSupersedesTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb/supersedes"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls-data-update/pkg/extract/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/extract/util/filepath"
	utilgit "github.com/MaineK00n/vuls-data-update/pkg/extract/util/git"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/releaseinfo"
)

// The column names the tables are read by. They are read by name and not by
// position because the two shapes share most of them in a different order, and
// because Microsoft has already changed the set once: "Update type" was added
// after these pages had run for years without it.
const (
	columnKB           = "KB article"
	columnBuild        = "Build"
	columnDate         = "Availability date"
	columnUpdateType   = "Update type"
	columnHotpatchType = "Type"
	// columnLatestBuild marks a lifecycle table, the one kind of table on
	// these pages that is not an update table. See isLifecycle.
	columnLatestBuild = "Latest build"
)

var (
	// kbPattern allows the space Microsoft leaves after KB elsewhere in this
	// estate, though these tables have not used one.
	kbPattern = regexp.MustCompile(`KB ?(\d{6,})`)

	buildPattern = regexp.MustCompile(`^(\d+)\.(\d+)$`)

	// updateTypePattern reads the cadence letter out of "2026-08 B", "2021-03
	// OOB", "2024.08 B *" and "2024.08 B*" alike: the month is one token however
	// Microsoft punctuates it, the letter is the next, and the footnote marker
	// appended to one row of one hotpatch calendar, with or without a space, is
	// not the letter.
	updateTypePattern = regexp.MustCompile(`^\S+ ([A-Z]+)`)

	// buildSuffixPattern is what every release-history label ends with, and the
	// only part of one that is not the release name: "Version 22H2 (OS build
	// 19045)", "Windows Server 2016 (OS build 14393)".
	buildSuffixPattern = regexp.MustCompile(`\s*\(OS build (\d+)\)$`)
)

// pages are the names fetch stores the release-information pages under, all of
// which every run reads.
var pages = []string{"windows-10", "windows-11", "windows-server"}

// The lines a build runs at once. Kept as strings because they are a grouping
// key and appear in warnings, where "hotpatch" says what "2" does not.
const (
	kindMonthly  = "monthly"
	kindOptional = "optional"
	kindHotpatch = "hotpatch"
)

type options struct {
	dir string
}

type Option interface {
	apply(*options)
}

type dirOption string

func (d dirOption) apply(opts *options) {
	opts.dir = string(d)
}

func WithDir(dir string) Option {
	return dirOption(dir)
}

// update is one row of a release history or a hotpatch calendar, read for what
// decides its place in a chain.
type update struct {
	kbID string
	url  string

	// page is the file the row was read from -- windows-10, windows-11,
	// windows-server -- which is the product, and which two releases sharing a
	// build number are told apart by.
	page string

	// release is the label the table was filed under, e.g. "Windows 10 Version
	// 22H2". It names the line for a reader; the chain is keyed on the build.
	release string

	major    int
	revision int

	date   time.Time
	letter string

	hotpatch bool

	// baseline marks the Baseline (Restart) rows of a hotpatch calendar, the
	// ones a hotpatch installs on top of rather than in place of, and where
	// the hotpatch line ends and restarts.
	baseline bool

	// unknownType marks a hotpatch calendar row whose Type isBaseline does
	// not recognise. It is read as a baseline for where the line restarts,
	// but not as one that replaces the hotpatches before it.
	unknownType bool

	// raw is the path this was read from, recorded on the KB so a record can be
	// traced back to the page it came from.
	raw string
}

// kind is the line within a release that an update belongs to.
func (u update) kind() string {
	switch {
	case u.hotpatch:
		return kindHotpatch
	case u.letter == "B":
		return kindMonthly
	default:
		return kindOptional
	}
}

func Extract(args string, opts ...Option) error {
	options := &options{
		dir: filepath.Join(util.CacheDir(), "extract", "microsoft", "releaseinfo"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	slog.Info("Extract Microsoft Release Information")

	// The raw tree is read and chained before the output is cleared, so a run
	// that cannot do either leaves the last good output where it was.
	us, err := read(args)
	if err != nil {
		return errors.Wrapf(err, "read %s", args)
	}

	kbs, err := chain(us)
	if err != nil {
		return errors.Wrap(err, "chain")
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	// A release whose updates before October 2019 all landed on one line is a
	// line that was not split. Every release Microsoft ran for a full month
	// then has both -- a second-Tuesday cumulative update and something
	// optional after it -- so one with only monthly rows means the letters
	// stopped being read, and one with no monthly rows means they stopped being
	// read the other way. Neither shows in the output: the KBs are all there,
	// chained into one long line that looks exactly like a right one. The
	// updates since are one line whatever their letters, so they are not
	// counted.
	//
	// A release of fewer than three updates is not counted. 26H1 opened with
	// two and was neither wrong nor finished.
	kinds := make(map[string]map[string]int)
	for _, u := range us {
		if u.hotpatch || !u.date.Before(oneLineSince) {
			continue
		}
		if kinds[u.release] == nil {
			kinds[u.release] = make(map[string]int)
		}
		kinds[u.release][u.kind()]++
	}
	for _, release := range slices.Sorted(maps.Keys(kinds)) {
		total := kinds[release][kindMonthly] + kinds[release][kindOptional]
		if total < 3 || len(kinds[release]) > 1 {
			continue
		}
		slog.Warn("a release ran every update on one line", slog.String("release", release), slog.String("line", slices.Collect(maps.Keys(kinds[release]))[0]), slog.Int("count", total))
	}

	for _, kb := range kbs {
		p, err := utilfilepath.Join(options.dir, "microsoftkb", fmt.Sprintf("%sxxx", kb.KBID[:len(kb.KBID)-3]), fmt.Sprintf("%s.json", kb.KBID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, kb, true); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}
	}

	if err := util.Write(filepath.Join(options.dir, "datasource.json"), datasourceTypes.DataSource{
		ID:   sourceTypes.MicrosoftReleaseInfo,
		Name: new("Microsoft Windows Release Information"),
		Raw: func() []repositoryTypes.Repository {
			r, _ := utilgit.GetDataSourceRepository(args)
			if r == nil {
				return nil
			}
			return []repositoryTypes.Repository{*r}
		}(),
		Extracted: func() *repositoryTypes.Repository {
			if u, err := utilgit.GetOrigin(options.dir); err == nil {
				return &repositoryTypes.Repository{URL: u}
			}
			return nil
		}(),
	}, false); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "datasource.json"))
	}

	return nil
}

// read walks the raw tree and returns the rows that are updates.
func read(args string) ([]update, error) {
	root := filepath.Join(args, "raw")

	var (
		us   []update
		read []string
	)
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(p) != ".json" {
			return nil
		}

		f, err := os.Open(p)
		if err != nil {
			return errors.Wrapf(err, "open %s", p)
		}
		defer f.Close()

		var page releaseinfo.Page
		if err := json.UnmarshalRead(f, &page); err != nil {
			return errors.Wrapf(err, "decode %s", p)
		}

		rel, err := filepath.Rel(root, p)
		if err != nil {
			return errors.Wrapf(err, "rel %s", p)
		}
		rel = filepath.ToSlash(rel)

		pus, err := parsePage(page, strings.TrimSuffix(rel, ".json"), rel)
		if err != nil {
			return errors.Wrapf(err, "parse %s", p)
		}
		// Each page has carried releases since its first. One read for none is
		// every one of its tables skipped -- a column renamed, a header
		// restyled -- and the other pages reading fine would not show it: the
		// output would just lose that page's KBs.
		if len(pus) == 0 {
			return errors.Errorf("no update in %s", p)
		}
		us = append(us, pus...)
		read = append(read, rel)

		return nil
	}); err != nil {
		return nil, errors.Wrapf(err, "walk %s", root)
	}

	// The check above sees only the pages that are there. One gone from the raw
	// tree reads as nothing at all, and the rest would replace the dataset with
	// a smaller one, so each is required by name, as fetch requires it.
	required := make([]string, 0, len(pages))
	missing := make([]string, 0, len(pages))
	for _, p := range pages {
		f := fmt.Sprintf("%s.json", p)
		required = append(required, f)
		if !slices.Contains(read, f) {
			missing = append(missing, f)
		}
	}
	if len(missing) > 0 {
		return nil, errors.Errorf("unexpected raw pages. expected: %q, actual: %q, missing: %q", required, read, missing)
	}

	return us, nil
}

// parsePage reads one page's tables for the rows that are updates.
func parsePage(page releaseinfo.Page, name, raw string) ([]update, error) {
	var us []update

	// The release name of a hotpatch calendar is not in its label -- Microsoft
	// files those under "Calendar year 2026", which says the year and not the
	// product, and a page runs two of them at once. It is taken from the release
	// history covering the same build, which is on the same page and says it in
	// full. The histories are read first for that reason.
	//
	// The label is the only thing tying a history to its release, and nothing
	// downstream would notice it pointing at the wrong one: a <strong> picked up
	// from the prose, a label naming another build, or a calendar whose Type
	// column was renamed and so reads as a history would each name KBs after the
	// wrong release -- the last also chaining its hotpatches across the
	// baselines between them. So a history's label has to name its build, and
	// its rows have to be of that build.
	releases := make(map[int]string)
	// majors is the build each release history covers, by its index in Tables.
	majors := make(map[int]int)
	for i, t := range page.Tables {
		if isLifecycle(t) || slices.Contains(t.Header, columnHotpatchType) {
			continue
		}
		m := buildSuffixPattern.FindStringSubmatch(t.Label)
		if m == nil {
			return nil, errors.Errorf("unexpected release history label. expected: %q, actual: %q", "<release> (OS build <major>)", t.Label)
		}
		major, err := strconv.Atoi(m[1])
		if err != nil {
			return nil, errors.Wrapf(err, "parse build in %q", t.Label)
		}
		if _, ok := releases[major]; ok {
			return nil, errors.Errorf("two release histories for build %d. label: %q", major, t.Label)
		}
		releases[major] = release(name, t.Label)
		majors[i] = major
	}

	for i, t := range page.Tables {
		if isLifecycle(t) {
			slog.Debug("not an update table", slog.String("path", raw), slog.String("label", t.Label))
			continue
		}

		hotpatch := slices.Contains(t.Header, columnHotpatchType)

		// The columns an update is read out of. A table missing one of them --
		// renamed, most likely -- cannot be read at all, and it fails the run
		// rather than being skipped: the other tables reading fine would replace
		// the last output with one lacking this table's KBs, and a hotpatch
		// calendar lacking them also loses its baselines, chaining the hotpatches
		// either side of each into one line.
		required := []string{columnKB, columnBuild, columnDate, columnUpdateType}
		missing := make([]string, 0, len(required))
		for _, c := range required {
			if !slices.Contains(t.Header, c) {
				missing = append(missing, c)
			}
		}
		if len(missing) > 0 {
			return nil, errors.Errorf("unexpected update table header. expected: %q among the columns, actual: %q, missing: %q, label: %q", required, t.Header, missing, t.Label)
		}

		for _, row := range t.Rows {
			u, ok, err := parseRow(t, row, name, raw)
			if err != nil {
				return nil, errors.Wrapf(err, "parse row. label: %q", t.Label)
			}
			if !ok {
				continue
			}
			u.hotpatch = hotpatch
			if !hotpatch && u.major != majors[i] {
				return nil, errors.Errorf("unexpected build in release history. expected: %d.<revision>, actual: %d.%d, label: %q, kb: %s", majors[i], u.major, u.revision, t.Label, u.kbID)
			}
			if hotpatch {
				var known bool
				u.baseline, known = isBaseline(t, row, raw, u.kbID)
				u.unknownType = !known

				// On a hotpatch line the date places an update, not only a
				// tie: the line is walked in date order, and a hotpatch links
				// from those of the month before (see chainHotpatch).
				if u.date.IsZero() {
					return nil, errors.Errorf("unexpected availability date in hotpatch calendar. expected: %q, actual: none readable, label: %q, kb: %s", time.DateOnly, t.Label, u.kbID)
				}

				// A calendar runs monthly hotpatches, and out-of-band ones
				// between them. Anything else is chained as out-of-band, where
				// it supersedes and is superseded by the least.
				switch u.letter {
				case "B", "OOB":
				default:
					slog.Warn("unexpected update type in hotpatch calendar, update is chained as out-of-band", slog.String("path", raw), slog.String("kb", u.kbID), slog.String("letter", u.letter))
				}

				// Every hotpatch calendar covers a release whose history is on
				// the same page. One without is that history lost or relabelled,
				// which costs its KBs their monthly chain as well as the name.
				r, ok := releases[u.major]
				if !ok {
					return nil, errors.Errorf("no release history for hotpatch build %d. label: %q, kb: %s", u.major, t.Label, u.kbID)
				}
				u.release = r
			}
			us = append(us, u)
		}
	}

	return us, nil
}

// isLifecycle reports whether t is a lifecycle table. Those state support dates
// rather than a history, and name only the latest update of each release, which
// the history they sit above already carries.
//
// It is recognised by a column of its own rather than by lacking one an update
// table has: every lifecycle table on the three pages has "Latest build", which
// no update table does. Lacking "KB article" would also take in an update table
// whose KB column was renamed, and skip it while the rest read fine. Every other
// table is held to the columns an update is read out of, so a renamed one fails
// the run instead, as does a lifecycle table that loses "Latest build".
func isLifecycle(t releaseinfo.Table) bool {
	return slices.Contains(t.Header, columnLatestBuild)
}

// parseRow reads one row, reporting false for the ones that are not updates.
func parseRow(t releaseinfo.Table, row []releaseinfo.Cell, name, raw string) (update, bool, error) {
	// A row is free to hold a cell more than its header names -- one hotpatch
	// row does -- but not one fewer. A row lacking a cell cannot say which
	// column lost it, and the KB cell gone would read as a month not shipped
	// yet, losing the KB without a word -- and, for a hotpatch calendar
	// baseline, the quarter boundary with it. No row on the pages as served on
	// 2026-12-03 is shorter than its header.
	if len(row) < len(t.Header) {
		return update{}, false, errors.Errorf("unexpected row length. expected: at least %d cells as in the header, actual: %d, path: %s, label: %q", len(t.Header), len(row), raw, t.Label)
	}
	cell := func(column string) releaseinfo.Cell {
		i := slices.Index(t.Header, column)
		if i < 0 {
			return releaseinfo.Cell{}
		}
		return row[i]
	}

	// An empty KB cell is a month the calendar has reached and Microsoft has
	// not shipped yet. One holding something else is a KB restyled out of the
	// pattern, and skipping it as unshipped would lose the KB without a word --
	// and, for a hotpatch calendar baseline, the quarter boundary with it,
	// chaining the hotpatches either side of it together. Every cell on the
	// pages as served on 2026-12-03 that the pattern does not match is empty.
	kbText := strings.TrimSpace(cell(columnKB).Text)
	if kbText == "" {
		slog.Debug("row names no KB", slog.String("path", raw), slog.String("label", t.Label))
		return update{}, false, nil
	}
	m := kbPattern.FindStringSubmatch(kbText)
	if m == nil {
		return update{}, false, errors.Errorf("unexpected KB article. expected: %q, actual: %q, path: %s, label: %q", "KB<number>", kbText, raw, t.Label)
	}

	// The build is the whole order. A row without one cannot be placed, and
	// every one of the 1,944 rows that names a KB has had it. A release history
	// loses the one KB to it. A hotpatch calendar would lose more: a baseline
	// dropped there would chain the hotpatches either side of it into one
	// quarter, so it fails instead.
	unreadable := func() (update, bool, error) {
		if slices.Contains(t.Header, columnHotpatchType) {
			return update{}, false, errors.Errorf("unexpected build in hotpatch calendar. expected: %q, actual: %q, kb: %s", "<major>.<revision>", cell(columnBuild).Text, m[1])
		}
		slog.Warn("unexpected build", slog.String("path", raw), slog.String("label", t.Label), slog.String("kb", m[1]), slog.String("build", cell(columnBuild).Text))
		return update{}, false, nil
	}
	bm := buildPattern.FindStringSubmatch(cell(columnBuild).Text)
	if bm == nil {
		return unreadable()
	}
	major, err := strconv.Atoi(bm[1])
	if err != nil {
		return unreadable()
	}
	revision, err := strconv.Atoi(bm[2])
	if err != nil {
		return unreadable()
	}

	// In a release history the date is a tiebreaker between two updates of one
	// build, not the order, so an empty or unreadable one costs the tie and not
	// the row: it is left zero, which chain reads as no date rather than the
	// oldest. A hotpatch calendar row without one fails in parsePage instead.
	// Every row on the pages as served on 2026-12-03 that names a KB has a
	// readable date.
	d := strings.TrimSpace(cell(columnDate).Text)
	date, err := time.Parse(time.DateOnly, d)
	if err != nil {
		slog.Warn("unexpected availability date", slog.String("path", raw), slog.String("kb", m[1]), slog.String("date", d))
		date = time.Time{}
	}

	// An unreadable cadence leaves the update on the optional line, where it
	// chains among updates that supersede nothing the estate is measured
	// against. Putting it on the monthly line instead would let it claim to
	// replace the cumulative updates.
	var letter string
	if lm := updateTypePattern.FindStringSubmatch(cell(columnUpdateType).Text); lm != nil {
		letter = lm[1]
	} else {
		slog.Warn("unexpected update type", slog.String("path", raw), slog.String("kb", m[1]), slog.String("update_type", cell(columnUpdateType).Text))
	}
	switch letter {
	case "A", "B", "C", "D", "E", "OOB":
	default:
		slog.Warn("unrecognised release cadence, update is left on the optional line", slog.String("path", raw), slog.String("kb", m[1]), slog.String("update_type", cell(columnUpdateType).Text))
	}

	return update{
		kbID:     m[1],
		url:      cell(columnKB).Href,
		page:     name,
		release:  release(name, t.Label),
		major:    major,
		revision: revision,
		date:     date,
		letter:   letter,
		raw:      raw,
	}, true, nil
}

// isBaseline reads a hotpatch calendar row's Type, and whether it knows it.
//
// A Type this does not recognise is read as a baseline. Mistaking a hotpatch
// for one costs the edges either side of it; mistaking a baseline for a
// hotpatch would join the quarters either side of it into one, chaining the
// last hotpatch before it to the first after. Such a row only restarts the
// line: what it is is not known, so it is not taken to replace the hotpatches
// before it, as a baseline does (see chainHotpatch).
func isBaseline(t releaseinfo.Table, row []releaseinfo.Cell, raw, kbID string) (bool, bool) {
	var typ string
	if i := slices.Index(t.Header, columnHotpatchType); i >= 0 && i < len(row) {
		typ = row[i].Text
	}

	switch {
	case strings.HasPrefix(typ, "Baseline"):
		return true, true
	case typ == "Hotpatch":
		return false, true
	default:
		slog.Warn("unexpected hotpatch type, update is read as a baseline", slog.String("path", raw), slog.String("kb", kbID), slog.String("type", typ))
		return true, false
	}
}

// release names the line a table covers, as a reader would say it.
//
// The Windows Server labels name their product in full; the Windows 10 and 11
// ones say "Version 22H2" and leave the product to the page, so the page
// supplies it. A label that is neither -- a hotpatch calendar's "Calendar year
// 2026" -- is left alone here and replaced by the release history's, which
// covers the same build.
func release(page, label string) string {
	name := buildSuffixPattern.ReplaceAllString(label, "")

	after, ok := strings.CutPrefix(name, "Version ")
	if !ok {
		return name
	}

	switch page {
	case "windows-10":
		return fmt.Sprintf("Windows 10 Version %s", after)
	case "windows-11":
		return fmt.Sprintf("Windows 11 Version %s", after)
	default:
		return name
	}
}

// chain turns the rows into KB records, chained into supersedence.
//
// An update ships to more than one release at a time -- KB5121003 is 26200.9168
// on one line and 26100.9168 on another -- so it takes its place in each of
// their chains and ends up with the edges of both.
func chain(us []update) ([]microsoftkbTypes.KB, error) {
	type buildLine struct {
		page  string
		major int
		kind  string
	}

	byLine := make(map[buildLine][]update)
	for _, u := range us {
		bl := buildLine{page: u.page, major: u.major, kind: u.kind()}
		byLine[bl] = append(byLine[bl], u)
	}

	// Two updates do share a revision, where Microsoft has shipped a build
	// twice off the same cadence. The release date decides those, and the KB
	// number only where even that ties -- ordering by the number alone would be
	// right by the accident that Microsoft allocates them in order, and wrong
	// the first time it does not. A row whose date could not be read has none
	// to compare, rather than the oldest: read as the zero time it would be put
	// first and superseded by the other, whichever came first. Where one has
	// none, the build it shares goes by KB number throughout -- deciding pair
	// by pair, by date where both have one, would let three at one build order
	// in a ring, and the sort return a different line from run to run.
	type build struct {
		page            string
		major, revision int
	}
	undated := make(map[build]bool)
	for _, u := range us {
		if u.date.IsZero() {
			undated[build{page: u.page, major: u.major, revision: u.revision}] = true
		}
	}
	order := func(x, y update) int {
		if c := cmp.Compare(x.revision, y.revision); c != 0 {
			return c
		}
		if !undated[build{page: x.page, major: x.major, revision: x.revision}] {
			if c := x.date.Compare(y.date); c != 0 {
				return c
			}
		}
		return cmp.Compare(x.kbID, y.kbID)
	}

	type cumulativeLine struct {
		page  string
		major int
	}
	cumulative := make(map[cumulativeLine][]update)

	var links []link
	for _, group := range byLine {
		slices.SortFunc(group, order)
		// A KB occupies one place on a line. Listed twice with another update
		// between -- re-released at a later build -- it would supersede and be
		// superseded by that update at once, and which place is the real one is
		// not something the table says.
		at := make(map[string]int)
		for i, u := range group {
			if j, ok := at[u.kbID]; ok && j != i-1 {
				return nil, errors.Errorf("KB%s is listed twice on one line with another update between. page: %s, build: %d, line: %s, revisions: %d.%d, %d.%d", u.kbID, u.page, u.major, u.kind(), u.major, group[j].revision, u.major, u.revision)
			}
			at[u.kbID] = i
		}

		if group[0].hotpatch {
			links = append(links, chainHotpatch(group)...)
			continue
		}

		cl := cumulativeLine{page: group[0].page, major: group[0].major}
		cumulative[cl] = append(cumulative[cl], group...)
	}
	for _, line := range cumulative {
		slices.SortFunc(line, order)

		// Updates shipped side by side for different architectures share one
		// place on the line: each replaces the update before them, and the one
		// after replaces each. The two lines of a build are walked together
		// here, since a pair may be split between them.
		var places [][]update
		placed := make(map[string]int)
		for _, u := range line {
			g, ok := parallelUpdates[u.kbID]
			if ok {
				if i, seen := placed[g]; seen {
					// One parallel to it sits further back, with another update
					// between: chained as served, the two would replace each
					// other's neighbours as well as the one between.
					if i != len(places)-1 {
						return nil, errors.Errorf("unexpected parallel updates. expected: KB%s next to the other updates of %q on one build, actual: another update between. page: %s, build: %d", u.kbID, g, u.page, u.major)
					}
					places[i] = append(places[i], u)
					continue
				}
				placed[g] = len(places)
			}
			places = append(places, []update{u})
		}

		ls, err := chainCumulative(places)
		if err != nil {
			return nil, errors.Wrap(err, "chain cumulative updates")
		}
		links = append(links, ls...)
	}

	kbs := make(map[string]*microsoftkbTypes.KB, len(us))
	for _, u := range us {
		kb, ok := kbs[u.kbID]
		if !ok {
			kb = &microsoftkbTypes.KB{
				KBID: u.kbID,
				URL:  u.url,
				DataSource: sourceTypes.Source{
					ID: sourceTypes.MicrosoftReleaseInfo,
				},
			}
			kbs[u.kbID] = kb
		}
		// A KB on two pages may be linked from only one of them.
		if kb.URL == "" {
			kb.URL = u.url
		}
		if u.release != "" && !slices.Contains(kb.Products, u.release) {
			kb.Products = append(kb.Products, u.release)
		}
		if !slices.Contains(kb.DataSource.Raws, u.raw) {
			kb.DataSource.Raws = append(kb.DataSource.Raws, u.raw)
		}
	}

	for _, l := range links {
		if l.older == l.newer {
			continue
		}
		if kb, ok := kbs[l.older]; ok {
			s := microsoftkbSupersededByTypes.SupersededBy{KBID: l.newer}
			if !slices.Contains(kb.SupersededBy, s) {
				kb.SupersededBy = append(kb.SupersededBy, s)
			}
		}
		if kb, ok := kbs[l.newer]; ok {
			s := microsoftkbSupersedesTypes.Supersedes{KBID: l.older}
			if !slices.Contains(kb.Supersedes, s) {
				kb.Supersedes = append(kb.Supersedes, s)
			}
		}
	}

	out := make([]microsoftkbTypes.KB, 0, len(kbs))
	for _, kb := range kbs {
		out = append(out, *kb)
	}
	return out, nil
}

// link is one supersedence edge, from the update replaced to the one replacing
// it.
type link struct{ older, newer string }

// oneLineSince is when a build line's monthly and optional releases became one
// line. Before it, the next month's update did not take up an optional one; from
// it, every update supersedes the one before it by revision, whatever its
// cadence. See the package documentation.
var oneLineSince = time.Date(2019, time.October, 1, 0, 0, 0, 0, time.UTC)

// chainCumulative links the places of one build's monthly and optional lines,
// in order, each place the updates that share it.
//
// A place released before oneLineSince links from the place before it on its
// own line, and one released since from the latest place of either: that is the
// place before it by revision, and, where that is an optional one released
// before oneLineSince, the monthly one before that as well, which nothing would
// supersede otherwise. A place whose date could not be read is taken as released
// before: it still links from its own line, and the place after it links from
// the other line as well, an edge the chain carries anyway.
//
// A KB listed again since, with an update of the other line between, would
// supersede and be superseded by that update at once, as one listed twice on
// its own line would (see chain), so it fails too.
func chainCumulative(places [][]update) ([]link, error) {
	var links []link
	latest := make(map[string]int)
	at := make(map[string]int)
	for i, p := range places {
		k := p[0].kind()
		var olders []int
		switch {
		case p[0].date.Before(oneLineSince):
			if j, ok := latest[k]; ok {
				olders = []int{j}
			}
			latest[k] = i
		default:
			for _, l := range []string{kindMonthly, kindOptional} {
				if j, ok := latest[l]; ok && !slices.Contains(olders, j) {
					olders = append(olders, j)
				}
			}
			latest[kindMonthly], latest[kindOptional] = i, i
		}
		// A KB found again past another update would supersede it and be
		// superseded by it. Whether that update is among the ones this place
		// links from is no test: one with no date moves only its own line, so
		// the first place can still be the latest of the other.
		for _, u := range p {
			if j, ok := at[u.kbID]; ok && j != i-1 {
				return nil, errors.Errorf("KB%s is listed twice on one line with another update between. page: %s, build: %d, revisions: %d.%d, %d.%d", u.kbID, u.page, u.major, u.major, places[j][0].revision, u.major, u.revision)
			}
		}
		for _, u := range p {
			at[u.kbID] = i
		}
		for _, j := range olders {
			for _, older := range places[j] {
				for _, newer := range p {
					links = append(links, link{older: older.kbID, newer: newer.kbID})
				}
			}
		}
	}
	return links, nil
}

// chainHotpatch links one hotpatch calendar's line.
//
// A hotpatch does not replace the baseline it installs on top of, so a hotpatch
// links from the monthly hotpatches of the latest earlier month since the
// baseline, as servicing has it. An out-of-band one takes the edge its month's
// monthly hotpatch would and is superseded by no hotpatch: the monthly hotpatch
// after it links to the monthly ones before it. The next baseline replaces
// both, the monthly hotpatches of the quarter's last month and every
// out-of-band one of the quarter, and the line restarts at it.
//
// Unlike servicing, no gap of more than a quarter is looked for: a calendar
// names each baseline in a row of its own, and a Type it does not know is read
// as one, restarting the line without replacing anything.
//
// The line is walked in date order, which is how a hotpatch finds its baseline:
// the one released last before it. Revision order is the same order on a
// calendar that is current, and the tie-break where two rows share a date. It
// is not the same on one that is stale, and a calendar has been: the Windows
// Server page served after August 2026 still had July as "Hotpatch
// 26100.32860", below the June baseline's 26100.32995, while its release
// history had July shipped as the baseline KB5099536 at 26100.33158. Walked by
// revision, that row sorts ahead of the June baseline: it is chained to May
// across it, and the June reset drops it from August's predecessors. A row
// built below an update released before it cannot exist, so neither its date
// nor its build places it. It is warned about and left off the line, and
// warned rather than failed on because the July row stayed that way for more
// than a month, which failing would have blocked extraction for. A baseline
// left off still closes the quarter before it.
func chainHotpatch(group []update) []link {
	month := func(t time.Time) time.Time { return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC) }

	group = slices.Clone(group)
	slices.SortStableFunc(group, func(x, y update) int { return x.date.Compare(y.date) })

	var links []link
	var monthly, outOfBand []update
	var latest update
	for _, u := range group {
		if u.revision < latest.revision {
			slog.Warn("hotpatch calendar row built below an update released before it, left unchained", slog.String("path", u.raw), slog.String("kb", u.kbID), slog.String("build", fmt.Sprintf("%d.%d", u.major, u.revision)), slog.String("date", u.date.Format(time.DateOnly)), slog.String("earlier_kb", latest.kbID), slog.String("earlier_build", fmt.Sprintf("%d.%d", latest.major, latest.revision)))
			// A baseline left off the line still closes the quarter before it:
			// the hotpatches after it are built on it, not on those, and the
			// next baseline is not the one that replaces those.
			if u.baseline {
				monthly, outOfBand = nil, nil
			}
			continue
		}
		latest = u

		// Every monthly hotpatch of the latest earlier month, so that two of
		// one month are both superseded and neither supersedes the other. A
		// baseline takes those of its own month as well: one released after
		// the month's hotpatch is the last thing to supersede it, as servicing
		// has it.
		var olders []update
		var at time.Time
		for i := len(monthly) - 1; i >= 0; i-- {
			m := month(monthly[i].date)
			if !u.baseline && !m.Before(month(u.date)) {
				continue
			}
			if at.IsZero() {
				at = m
			}
			if !m.Equal(at) {
				break
			}
			olders = append(olders, monthly[i])
		}

		switch {
		case u.unknownType:
			// Where the line restarts, as the baseline it is read as, but
			// not known to replace anything.
			monthly, outOfBand = nil, nil
		case u.baseline:
			// The baseline replaces what the quarter left standing: the
			// monthly hotpatches of its last month, and every out-of-band one,
			// which no hotpatch after it does.
			for _, older := range slices.Concat(olders, outOfBand) {
				links = append(links, link{older: older.kbID, newer: u.kbID})
			}
			monthly, outOfBand = nil, nil
		default:
			for _, older := range olders {
				links = append(links, link{older: older.kbID, newer: u.kbID})
			}
			switch u.letter {
			case "B":
				monthly = append(monthly, u)
			default:
				outOfBand = append(outOfBand, u)
			}
		}
	}
	return links
}

// parallelUpdates groups updates Microsoft shipped side by side for different
// architectures with none in common, which therefore do not replace one another
// however their builds run. Each is keyed by KB ID, and the KBs of one group
// share a value. Over the edges on the pages as served on 2026-12-03, checked
// against the architectures the Update Catalog lists, this pair is the only one
// sharing no architecture.
//
// The Catalog is not the whole of it. It lists KB5014697, Windows 11 Version
// 21H2's security update of June 14th, 2022, for x64-based systems alone, so
// that KB5016138, the out-of-band update of June 20th for ARM64-based ones,
// looked parallel to it. The deployment table of that month ships KB5014697 for
// ARM64 as well, and KB5016138 is cumulative and installed there in its place:
// it does replace KB5014697, on ARM64.
var parallelUpdates = map[string]string{
	// Windows 10 Version 1709, January 2018: KB4073290 (16299.194, January
	// 17th) is for x64-based systems and KB4073291 (16299.201, January 18th)
	// for x86-based ones, as the Update Catalog lists them; KB4058258
	// (16299.214) after them is for both.
	"4073290": "2018-01 1709",
	"4073291": "2018-01 1709",
}
