// Package servicing extracts supersedence from Microsoft's servicing articles.
//
// The articles carry no supersedence of their own -- each states a title and
// its own address, a .NET Framework one also the updates it is made of, and
// nothing more. What they do carry is a series: every article of one lists all
// of them, expired members included, which is the whole reason this source
// exists. The order of that series is the supersedence, and reading it out is
// this package's job.
//
// The order comes from two things, both in the title. Where Microsoft gives OS
// build numbers, revision order within one build is supersedence -- within one
// release cadence as well, for the updates before October 2019. Where it does
// not -- .NET Framework and the pre-Windows-10 rollups -- the release date
// decides it, within one series and one track.
// The hotpatch series carry build numbers and are the exception: a hotpatch is
// not cumulative past the baseline it was installed over, so they are chained
// only back to the last baseline, and forward to the next one.
//
// Neither the directory an article sits in nor the series as a whole can be
// used for this:
//
//   - os/windows-11 holds six versions at once, 21H2 through 26H1. An update to
//     22621 has nothing to do with one to 26100, and only the build number says
//     so.
//   - The directory is not the release date. It disagrees with the date in the
//     title on 272 of the 2,535 articles filed under one -- and the shape is
//     always .../2022/12/january-26-2023-..., the month the work was done
//     against the month it shipped -- so it is the title that is read, never
//     the path.
//   - A legacy series runs two tracks side by side, a Monthly Rollup and a
//     Security-only update. They supersede along their own lines and are kept
//     apart.
//
// What the directory does say is which product line an article belongs to, and
// there it is better than the title. Microsoft renames products under a stable
// path -- "Microsoft server operating system version 21H2" became "Windows
// Server 2022" in the titles of dotnetframework/microsoft-server/2022 -- and
// widens and narrows the list of products a .NET article names while the line
// runs on. Reading the line out of the title instead loses those, so the path
// is what is read and the title is what is measured against. The one exception
// is the bare dotnetframework line, whose path names no product: there the
// releases its titles name are the lines (see chainLines), and a release
// renamed in its titles would start a line of its own.
//
// Articles naming no KB are not updates and are skipped: the "Windows 10 update
// history" and "Windows 11, version NNHN update history" hub pages, "End of
// servicing statement" and the support-lifecycle notices, 30 in 2,580.
//
// The rules are checked by taking the pairs each would produce and asking
// whether msuc, wsusscn2 or cvrf records supersedence between them, counting
// only the pairs whose two KBs both appear in that union -- roughly half of the
// .NET ones do not, and a pair with an unknown end can neither confirm nor
// deny. An edge is confirmed if the union records it or reaches it, since the
// union holds direct edges where a chain holds a transitive reduction. Over the
// whole 2,580-article tree that comes to 1,853 of 2,118.
package servicing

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
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/servicing"
)

var (
	// kbPattern allows the space Microsoft has left after KB once, in
	// "January 26, 2017-KB 3216755 (OS Build 14393.726)". Without it that
	// article reads as naming no KB and is dropped as though it were a hub page.
	kbPattern = regexp.MustCompile(`KB ?(\d{6,})`)

	// entryPattern is an individual update's entry as every one on record
	// reads: the number of its link to the update's own article, its
	// description, and its KB in brackets.
	entryPattern = regexp.MustCompile(`^(\d{6,}) Description of the .*\(KB ?(\d{6,})\)$`)

	// datePattern is the release date every article that names a KB opens with,
	// in any of the separators Microsoft has used between it and the KB. The
	// comma is optional for the same reason: "March 18 2021-KB5001633" is
	// missing it, alone in 2,549 articles.
	datePattern = regexp.MustCompile(`^([A-Z][a-z]+ \d{1,2},? \d{4})`)

	// yearPattern and monthPattern recognise the yyyy/mm directories Microsoft
	// files most, but not all, articles beneath.
	yearPattern  = regexp.MustCompile(`^(19|20)\d{2}$`)
	monthPattern = regexp.MustCompile(`^(0[1-9]|1[0-2])$`)

	// buildsPattern is the parenthetical Microsoft puts OS builds in, singular
	// for one and plural for the several an update ships to at once:
	// "(OS Build 28000.2525)", "(OS Builds 26200.8973 and 26100.8973)".
	buildsPattern = regexp.MustCompile(`OS Builds? ([^)]+)`)
	buildPattern  = regexp.MustCompile(`(\d+)\.(\d+)`)

	// productsPattern is what a .NET title names after its version list, the
	// products the update is for: "for .NET Framework 3.5 and 4.8.1 for Windows
	// 11, version 22H2 and Windows 11, version 23H2". versionPattern picks the
	// releases out of that -- 22H2, 24H2, 1809, 2019, 2012 R2 -- which is the
	// part that tells two of one directory apart. The OS series name none: their
	// titles carry the kind and leave the product to the directory.
	//
	// An R2 is a release of its own, not the year it follows: Windows Server
	// 2012 R2 is not 2012, and the bare dotnetframework line, which chains each
	// release its titles name on its own (see chainLines), would otherwise chain
	// the rollups of the two into each other. That holds wherever releases are
	// read, so Windows Server 2008 R2 reads as 2008 r2 too. Every title on
	// record writes the R2 after one space, and the title is read with each run
	// of white space in it as one space (see read). A dash -- Unicode's dash
	// punctuation, \p{Pd} -- spaced or not, or nothing at all before it reads
	// the same (see products): a spelling read as the year would join the two
	// lines again, silently.
	//
	// buildSuffixPattern is cut out first. "for Windows 11, version 26H1 (build
	// 28000) and later" names one release and would otherwise yield two, the
	// second being the first four digits of a build number. Two products count
	// as one line on any overlap at all, so a spurious release would join lines
	// that should be apart, and in the bare dotnetframework line, where the
	// releases are the lines, it would make up a line of its own. Either way it
	// would do it silently.
	productsPattern    = regexp.MustCompile(`\.NET Framework .*? for (.*)`)
	buildSuffixPattern = regexp.MustCompile(`(?i)\(build [^)]*\)`)
	versionPattern     = regexp.MustCompile(`(?i)\b\d{2}h\d\b|\b\d{4}(?: ?\p{Pd}? ?r2)?\b`)
)

// hotpatchPrefix is where Microsoft files the hotpatch series, one per product:
// os/hotpatch/windows-11, os/hotpatch/windows-server-2025 and the rest.
const hotpatchPrefix = "os/hotpatch/"

// bareDotNetLine is the series of the .NET articles Microsoft files with no
// product in their path, dotnetframework/YYYY/MM/<article>. Every other series
// names its product in its path, even the few, such as office and sql, that
// file an article under nothing but the product's name.
const bareDotNetLine = "dotnetframework"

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

// build is one OS build an update ships to, split so that updates to the same
// line can be ordered without the ones to every other line coming with them.
type build struct {
	major    int
	revision int
}

// article is one servicing article, read for what decides its place in a chain.
type article struct {
	kbID string
	url  string
	date time.Time

	// line is the series the article was stored under, e.g. os/windows-11 or
	// dotnetframework/windows-11/22h2.
	line string

	// track keeps a Monthly Rollup from superseding a Security-only update.
	track string

	// products are the OS releases the title names, which tell two lines apart
	// where one directory holds both, and are the lines themselves in the bare
	// dotnetframework line (see chainLines). Empty where the title names none.
	products []string

	builds []build

	// hotpatch is what the article is in a hotpatch series, and empty outside
	// one. Those series are chained by rules of their own; see chainHotpatch.
	hotpatch string

	// individual are the KBs of the updates the article's update is made of,
	// one for each product version it installs. See contain.
	individual []string

	// raw is the path this was read from, recorded on the KB so a record can be
	// traced back to the page it came from.
	raw string
}

// chainLines are the lines an article chains along: the series it was stored
// under, or, in the bare dotnetframework line, which names no product in its
// path, one for each release its title names. There the directory is not a
// product line. Chained by date as one, a release would supersede whatever
// another shipped on the date before it, whenever the two did not ship on the
// same dates -- a seed missing for one of them, or a release of one alone --
// and would lose its own release before it. An article there whose title names
// no release is on none.
//
// A release's line is named "<series> <release>", "dotnetframework 2012 r2"
// say, which is the series the shipped-twice warning and the check for a series
// with no supersedence at all give for it. A release is told by what
// products reads out of the title, its version alone. That holds for the
// Windows Server releases the line holds, each its own year, and would not for
// two products sharing a version: a Windows 10 and a Windows 11 version 22H2
// there would chain as one. Those two file their .NET articles under paths of
// their own, dotnetframework/windows-10/<version> and
// dotnetframework/windows-11/<version>, where the path is the line, and none is
// in the bare line. A title can name one version twice -- "Windows 11,
// version 24H2, Windows 11, version 25H2 and Microsoft server operating system
// 24H2" -- and its article is on that line once.
func (a article) chainLines() []string {
	switch {
	case a.line != bareDotNetLine:
		return []string{a.line}
	case len(a.products) == 0:
		return nil
	}
	ls := make([]string, 0, len(a.products))
	for _, p := range a.products {
		if l := a.line + " " + p; !slices.Contains(ls, l) {
			ls = append(ls, l)
		}
	}
	return ls
}

func Extract(args string, opts ...Option) error {
	options := &options{
		dir: filepath.Join(util.CacheDir(), "extract", "microsoft", "servicing"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Extract Microsoft Servicing")

	as, baselines, err := read(args)
	if err != nil {
		return errors.Wrapf(err, "read %s", args)
	}

	// An unrecognised track is recorded and left unchained, which does not show
	// in the output -- the KB is there, only its edges are missing. A product
	// family arriving as a kind this has not seen would otherwise extract clean
	// with no supersedence at all, so it is reported per series with a page to
	// go and look at. Articles carrying build numbers are chained by those and
	// never consult the track, so they are not counted.
	//
	// A hotpatch series consults neither, so what counts there is an article
	// that is neither a hotpatch nor a baseline -- the Security Updates for
	// Windows Server Update Services Microsoft files among them.
	unchained := make(map[string]int)
	example := make(map[string]string)
	for _, a := range as {
		switch a.hotpatch {
		case "":
			if a.track != trackUnknown || len(a.builds) > 0 {
				continue
			}
		case hotpatchOther:
		default:
			continue
		}
		unchained[a.line]++
		if _, ok := example[a.line]; !ok {
			example[a.line] = a.raw
		}
	}
	for _, line := range slices.Sorted(maps.Keys(unchained)) {
		slog.Warn("articles of an unrecognised kind are left unchained", slog.String("series", line), slog.Int("count", unchained[line]), slog.String("example", example[line]))
	}

	// Two articles of one date in one track are releases beside each other, and
	// chain as such rather than into one another. That they exist at all is
	// worth saying: a date-ordered series is meant to be one line, so a date it
	// ships twice on is usually a directory holding two -- dotnetframework's
	// windows-11/22h2 ran a 22H2 and a 23H2 package side by side for two months
	// before merging them back. The edges are not wrong, but the series is a
	// coarser thing than it looks and the page is worth reading.
	together := coreleased(as)
	for _, line := range slices.Sorted(maps.Keys(together)) {
		for _, d := range together[line] {
			slog.Warn("a series released more than one article of a track on one date", slog.String("series", line), slog.String("date", d.date), slog.Int("count", d.count), slog.String("example", d.example))
		}
	}

	kbs := chain(as, baselines)

	// A series of several articles that comes out with no supersedence at all is
	// the failure this cannot otherwise see. The warnings above catch an article
	// whose kind is unrecognised and a bare .NET article that names no release,
	// but an article can be read perfectly and still chain to nothing -- by
	// being filed away from the rest of its line, where there is nothing to
	// chain it to.
	// os/windows holds two, KB5070882 at 14393.8524 and KB5070883 at 17763.7922,
	// while os/windows-10 runs 191 articles of one build and 164 of the other.
	// Nothing about either article is wrong, so nothing else reports them.
	//
	// A series of one is not counted: it has no second article to link to and
	// says nothing by having no edges.
	//
	// An article is counted on the lines it chains along (see chainLines), so
	// that in the bare .NET line a release that chains to nothing is not hidden
	// by another that does. One its OS builds chain is counted under its series,
	// where they chain it (see chain), and so is one there on no line.
	// A line is linked when one of its articles supersedes another of them, so
	// that an edge an article has along another line, as one whose title names
	// two releases can, does not count for this one.
	supersedes := make(map[string][]string, len(kbs))
	for _, kb := range kbs {
		for _, sup := range kb.Supersedes {
			supersedes[kb.KBID] = append(supersedes[kb.KBID], sup.KBID)
		}
	}
	held := make(map[string]map[string]struct{})
	for _, a := range as {
		ls := a.chainLines()
		if len(ls) == 0 || len(a.builds) > 0 {
			ls = []string{a.line}
		}
		for _, l := range ls {
			if held[l] == nil {
				held[l] = make(map[string]struct{})
			}
			held[l][a.kbID] = struct{}{}
		}
	}
	for _, line := range slices.Sorted(maps.Keys(held)) {
		if len(held[line]) < 2 {
			continue
		}
		linked := func(k string) bool {
			return slices.ContainsFunc(supersedes[k], func(older string) bool {
				_, ok := held[line][older]
				return ok
			})
		}
		if slices.ContainsFunc(slices.Collect(maps.Keys(held[line])), linked) {
			continue
		}
		slog.Warn("a series of several articles came out with no supersedence at all", slog.String("series", line), slog.Int("count", len(held[line])))
	}

	// Only now, so that the check above is of the series alone: an update
	// superseding the updates it is made of says nothing of whether its series
	// chained.
	contain(kbs, as)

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
		ID:   sourceTypes.MicrosoftServicing,
		Name: new("Microsoft Servicing Articles"),
		Raw: func() []repositoryTypes.Repository {
			r, _ := utilgit.GetDataSourceRepository(args)
			if r == nil {
				return nil
			}
			return []repositoryTypes.Repository{*r}
		}(),
		Extracted: utilgit.GetExtractedRepository(options.dir),
	}, false); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "datasource.json"))
	}

	return nil
}

// read walks the raw tree and returns the articles that are updates, and the
// dates each hotpatch series took a baseline on.
func read(args string) ([]article, map[string][]time.Time, error) {
	root := filepath.Join(args, "raw")

	var as []article
	baselines := make(map[string][]time.Time)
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

		var a servicing.Article
		if err := json.UnmarshalRead(f, &a); err != nil {
			return errors.Wrapf(err, "decode %s", p)
		}

		rel, err := filepath.Rel(root, p)
		if err != nil {
			return errors.Wrapf(err, "rel %s", p)
		}
		rel = filepath.ToSlash(rel)
		line := series(rel)

		// The title is read with each run of white space in it as one space.
		// The fetcher collapses runs of ASCII white space, but Go's \s is not a
		// no-break space, and one before an R2, beside a space or not, would
		// leave Windows Server 2012 R2 read as 2012. No title an update or a
		// baseline is read from has one on record.
		a.Title = strings.Join(strings.Fields(a.Title), " ")

		// A baseline is an announcement, not an update: "The April 2026 security
		// baseline will be available starting April 14, 2026. For more
		// information, see KB5082063." What installs is the cumulative update
		// it points to, and the KB some of them carry in the title -- KB5086656
		// on that one -- is the article's own, in no catalog and no advisory.
		// So it is read for its date and never recorded, KB or not; half of
		// them name none, and one that went unread would join the quarters
		// either side of it into one.
		if strings.HasPrefix(line, hotpatchPrefix) && strings.Contains(strings.ToLower(a.Title), "baseline") {
			date, ok := releaseDate(a.Title)
			if !ok {
				slog.Warn("no date in baseline title", slog.String("path", rel), slog.String("title", a.Title))
				return nil
			}
			baselines[line] = append(baselines[line], date)
			return nil
		}

		parsed, ok := parse(a, rel, line)
		if !ok {
			// A hub page or a servicing statement rather than an update. There
			// is no KB to record and no place in any chain.
			slog.Debug("not an update", slog.String("path", rel), slog.String("title", a.Title))
			return nil
		}
		parsed.individual, err = individualUpdates(parsed.kbID, a.IndividualUpdates)
		if err != nil {
			return errors.Wrapf(err, "read the individual updates of %s", p)
		}

		as = append(as, parsed)

		return nil
	}); err != nil {
		return nil, nil, errors.Wrapf(err, "walk %s", root)
	}

	return as, baselines, nil
}

// releaseDate reads the date a title opens with.
func releaseDate(title string) (time.Time, bool) {
	m := datePattern.FindStringSubmatch(title)
	if m == nil {
		return time.Time{}, false
	}
	date, err := time.Parse("January 2, 2006", m[1])
	if err != nil {
		date, err = time.Parse("January 2 2006", m[1])
	}
	if err != nil {
		return time.Time{}, false
	}
	return date, true
}

// parse reads an article for what decides its place in a chain, reporting false
// for the pages that are not updates.
func parse(a servicing.Article, rel, line string) (article, bool) {
	m := kbPattern.FindStringSubmatch(a.Title)
	if m == nil {
		return article{}, false
	}

	date, ok := releaseDate(a.Title)
	if !ok {
		// Every article naming a KB carries a date -- 2,550 of 2,550 -- so one
		// without is a title shape this has not seen rather than an update that
		// has no date. Ordering it by guesswork would put an edge where there
		// may be none.
		slog.Warn("no date in title", slog.String("path", rel), slog.String("title", a.Title))
		return article{}, false
	}

	var builds []build
	if bm := buildsPattern.FindStringSubmatch(a.Title); bm != nil {
		for _, b := range buildPattern.FindAllStringSubmatch(bm[1], -1) {
			major, err := strconv.Atoi(b[1])
			if err != nil {
				continue
			}
			revision, err := strconv.Atoi(b[2])
			if err != nil {
				continue
			}
			builds = append(builds, build{major: major, revision: revision})
		}
	}

	parsed := article{
		kbID:     m[1],
		url:      a.URL,
		date:     date,
		line:     line,
		track:    track(a.Title),
		products: products(a.Title),
		builds:   builds,
		hotpatch: hotpatch(line, a.Title),
		raw:      rel,
	}
	if len(parsed.chainLines()) == 0 && len(parsed.builds) == 0 {
		// Every series but one names its product in the path. The exception is
		// the bare dotnetframework line, whose path names no product, so the
		// title alone says which product an article is for. Its dated articles
		// are the Windows Server 2008 SP2 updates of 2025 and the Windows Server
		// 2012 and 2012 R2 rollups of 2026, and each release their titles name
		// is chained on its own (see chainLines). An article there whose title
		// no release is read from is on no line anything says, and unless its
		// OS builds chain it, it is left unchained rather than ordered by
		// guesswork.
		slog.Warn("no product in path and no release read from title, article is left unchained", slog.String("path", rel), slog.String("title", a.Title))
	}

	return parsed, true
}

// individualUpdates reads the KB each entry of an article's individual updates
// names:
//
//	5137287 Description of the Cumulative Update for .NET Framework 3.5 and 4.8 for Windows Server 2022 (KB5137287)
//
// The fetcher reads the lists of the .NET Framework articles alone, and writes
// one only where every entry in it reads that way, as all 571 on record do: the
// number, "Description of the", and the same number as a KB in brackets at the
// end, with no other KB in it, white space of every kind read as one space. An
// entry of any other shape is not one it wrote, and is an error rather than
// guessed at.
//
// The update's own KB is left out. Three updates of 2022 for Windows 10 are a
// single package for every version they are for, and list that package under
// their own KB -- KB5015730 once for each of the three versions -- and an
// update is not made of itself.
func individualUpdates(kbID string, entries []string) ([]string, error) {
	kbs := make([]string, 0, len(entries))
	for _, e := range entries {
		e = strings.Join(strings.Fields(e), " ")
		var named []string
		for _, m := range kbPattern.FindAllStringSubmatch(e, -1) {
			if !slices.Contains(named, m[1]) {
				named = append(named, m[1])
			}
		}
		// The KB in brackets is one of those named, and so the one.
		if m := entryPattern.FindStringSubmatch(e); m == nil || m[1] != m[2] || len(named) != 1 {
			return nil, errors.Errorf("unexpected individual update entry. expected: %q, actual: %q", "<number> Description of the ... (KB<the same number>)", e)
		}
		if named[0] == kbID || slices.Contains(kbs, named[0]) {
			continue
		}
		kbs = append(kbs, named[0])
	}
	return kbs, nil
}

// hotpatch tells apart what a hotpatch series files, other than the baselines
// read already.
func hotpatch(line, title string) string {
	if !strings.HasPrefix(line, hotpatchPrefix) {
		return ""
	}
	lower := strings.ToLower(title)
	switch {
	case !strings.Contains(lower, "hotpatch"):
		return hotpatchOther
	case strings.Contains(lower, "out-of-band"):
		return hotpatchOutOfBand
	default:
		return hotpatchMonthly
	}
}

const (
	hotpatchMonthly   = "monthly"
	hotpatchOutOfBand = "out-of-band"
	hotpatchOther     = "other"
)

// products are the OS releases a title names, lowercased. Nothing is returned
// for the titles that name none.
func products(title string) []string {
	m := productsPattern.FindStringSubmatch(title)
	if m == nil {
		return nil
	}
	vs := versionPattern.FindAllString(strings.ToLower(buildSuffixPattern.ReplaceAllString(m[1], " ")), -1)
	for i, v := range vs {
		// "2012 R2", "2012-R2", "2012 – R2" and "2012R2" are one release.
		if strings.HasSuffix(v, "r2") {
			vs[i] = v[:4] + " r2"
		}
	}
	return vs
}

// sameLine reports whether two articles of one date and one directory belong to
// the same product line, which is what their titles have to settle: the
// directory has already said they are together and it is wrong.
//
// A title naming no product answers yes, which is what every OS series does and
// is the behaviour there was before there was anything to compare.
func sameLine(x, y article) bool {
	if len(x.products) == 0 || len(y.products) == 0 {
		return true
	}
	for _, p := range x.products {
		if slices.Contains(y.products, p) {
			return true
		}
	}
	return false
}

// series is the product line an article was filed under: its directory, minus
// the yyyy/mm Microsoft files most but not all articles beneath.
//
// The month cannot be taken off by counting segments. Three shapes exist --
// dotnetframework/windows-10/1809/2026/07/<slug>, dotnetframework/2026/07/<slug>
// with no product, and dotnetframework/windows-11/25h2/<slug> with no month --
// and dropping a fixed three from the end reads the product of the third as a
// date and loses it. Fifteen articles under windows-11/25h2, 26h1 and 3-5 were
// collapsed onto one another that way.
//
// A hotpatch series is filed by year alone, os/hotpatch/windows-11/2026/<slug>,
// and loses the year too, or December's hotpatch and February's would sit in
// series of their own. Only there: elsewhere a four-digit segment can be a
// product, and dotnetframework/windows-10/1909 is Windows 10 version 1909.
func series(rel string) string {
	segs := strings.Split(rel, "/")
	if len(segs) < 2 {
		return rel
	}
	segs = segs[:len(segs)-1]
	if len(segs) >= 2 && yearPattern.MatchString(segs[len(segs)-2]) && monthPattern.MatchString(segs[len(segs)-1]) {
		segs = segs[:len(segs)-2]
	}
	if strings.HasPrefix(rel, hotpatchPrefix) && len(segs) >= 1 && yearPattern.MatchString(segs[len(segs)-1]) {
		segs = segs[:len(segs)-1]
	}
	return strings.Join(segs, "/")
}

// track tells apart the lines a legacy series runs at once. The four of them --
// server-2008, server-2012, windows-7 and windows-8-1 -- carry a Monthly
// Rollup, a Security-only update and a Preview of Monthly Rollup, interleaved
// by date.
//
// Only the rollup line is cumulative, and it is the only one chained. Taking
// each track's pairs across all four series and asking whether msuc, wsusscn2
// or cvrf records supersedence between them:
//
//	rollup          386 pairs, 384 confirmed   99%
//	security-only   165 pairs,   6 confirmed    4%
//
// A Security-only update carries one month's fixes and nothing before it, so
// ordering them by date and joining them would assert 159 replacements that no
// source records and that do not happen. They are recorded as KBs and left
// unchained. os/windows-8-1 is the plainest case: 65 pairs, none recorded.
//
// It is superseded across tracks instead, by the rollup of its own month, which
// carries the same fixes and the months before them. Almost no source records
// that -- 5 of 187 same-month pairs -- but msuc synthesises the same edge for
// the same reason, that "Microsoft does NOT consistently record cross-track
// supersession" while "the broader-track update is functionally a superset of
// the narrower".
//
// A Preview is a line of its own, not part of the rollup one. Chained to each
// other they confirm 116 of 116, and each is superseded by the rollup of the
// month it previews, 136 of 137. Ordering them into the rollup line by date
// instead loses the first of those and asserts what the second denies -- that a
// preview supersedes the rollup of its own month, which no source records at
// all, 0 of 130.
//
// The names are matched as Microsoft writes them, case and all, with the one
// casing slip it has made -- "(Monthly rollup)", once in 2,549 articles --
// spelled out rather than folded away. Folding the case would also take in the
// three .NET articles titled "Cumulative update", and those do not belong to
// the line they sit in: msuc has KB4483452 superseding both KB4480056 of
// January 8th and KB4481031 of January 22nd, which makes the second a release
// beside the first rather than after it. Chaining them would assert an edge
// that the record contradicts.
//
// "Security and Quality Rollup" is the .NET legacy line's own name for its
// cumulative track. Microsoft files the dated articles of that name in the bare
// dotnetframework line, the Windows Server 2008 SP2 rollups of 2025 and the
// Windows Server 2012 and 2012 R2 rollups of 2026. Chained along each release,
// the eight on record when this was written make five pairs, and msuc and
// wsusscn2 record all five.
func track(title string) string {
	switch {
	case strings.Contains(title, "Security-only"), strings.Contains(title, "Security Only"):
		return trackSecurityOnly
	case strings.Contains(title, "Preview"):
		return trackPreview
	case strings.Contains(title, "Monthly Rollup"), strings.Contains(title, "Monthly rollup"),
		strings.Contains(title, "Cumulative Update"), strings.Contains(title, "Security and Quality Rollup"):
		return trackRollup
	default:
		return trackUnknown
	}
}

const (
	trackRollup       = "rollup"
	trackSecurityOnly = "security-only"
	trackPreview      = "preview"
	trackUnknown      = ""
)

// oneLineSince is when a build line's monthly and optional releases became one
// line, as releaseinfo finds it.
var oneLineSince = time.Date(2019, time.October, 1, 0, 0, 0, 0, time.UTC)

// isPatchTuesday reports whether t is the second Tuesday of its month, the day
// Microsoft ships the cumulative update the build line is carried by. A Tuesday
// falling on the 8th through the 14th is the second one of its month.
func isPatchTuesday(t time.Time) bool {
	return t.Weekday() == time.Tuesday && t.Day() >= 8 && t.Day() <= 14
}

// sameDay is one date a series shipped more than one article of a track on.
type sameDay struct {
	date    string
	count   int
	example string
}

// coreleased finds the dates a date-ordered series shipped more than one
// article of one track on, by the lines they chain along (see chainLines) and
// in date order. Articles carrying build numbers are ordered by those and share
// a date freely, so they are not counted.
func coreleased(as []article) map[string][]sameDay {
	type key struct {
		line, track string
		date        time.Time
	}
	days := make(map[key][]article)
	for _, a := range as {
		if len(a.builds) > 0 || a.track == trackUnknown {
			continue
		}
		for _, l := range a.chainLines() {
			k := key{line: l, track: a.track, date: a.date}
			days[k] = append(days[k], a)
		}
	}

	out := make(map[string][]sameDay)
	for k, group := range days {
		if len(group) < 2 {
			continue
		}
		out[k.line] = append(out[k.line], sameDay{
			date:    k.date.Format(time.DateOnly),
			count:   len(group),
			example: slices.MinFunc(group, func(x, y article) int { return cmp.Compare(x.raw, y.raw) }).raw,
		})
	}
	for line := range out {
		slices.SortFunc(out[line], func(x, y sameDay) int { return cmp.Compare(x.date, y.date) })
	}
	return out
}

// dates splits a date-sorted group into the runs that share one date.
func dates(group []article) [][]article {
	var out [][]article
	for i := 0; i < len(group); {
		j := i + 1
		for j < len(group) && group[j].date.Equal(group[i].date) {
			j++
		}
		out = append(out, group[i:j])
		i = j
	}
	return out
}

// chain turns the articles into KB records, chained into supersedence.
//
// An update ships to more than one build at a time -- "(OS Builds 26200.8973
// and 26100.8973)" is one KB on two lines -- so it takes its place in each of
// their chains and ends up with the edges of both.
func chain(as []article, baselines map[string][]time.Time) []microsoftkbTypes.KB {
	type link struct{ older, newer string }
	var links []link

	// A hotpatch series carries build numbers and is not ordered by them; it is
	// chained on its own, and kept out of every rule below.
	for _, l := range chainHotpatch(as, baselines) {
		links = append(links, link{older: l[0], newer: l[1]})
	}

	// By build where Microsoft gives one, within one series. Revision order is
	// supersedence: a cumulative update at .8973 contains .8894.
	//
	// A build number is not unique across series -- Windows 11 24H2 and Windows
	// Server 2025 are both 26100, shipping their own KBs at the same revisions --
	// so the series has to be part of the key or the two interleave into one
	// chain and each claims to supersede the other's updates. Keyed this way
	// os/windows-server confirms 156 of 156.
	//
	// Until October 2019 a build line ran two releases a month and only one of
	// them was the line. The cumulative update of the second Tuesday was what
	// the next month's built on; the optional releases of the weeks after it,
	// and the out-of-band ones, carried the same fixes to the same build without
	// the following month ever taking them up. Microsoft's revision numbers
	// interleave the two, so ordering by revision alone threads them into one
	// chain -- msuc has KB4022727 of June 13th, 2017 superseded by KB4025338 of
	// July 11th, and KB4032695 of June 27th, whose revision falls between them,
	// superseded by neither of them but by the next month's optional release.
	// Since then it records the two as one line by revision, whatever the
	// cadence: KB5132061, the security update of November 11th, 2026,
	// supersedes the optional and the out-of-band releases of October as well as
	// October's security update. releaseinfo has the evidence and the date
	// (oneLineSince); the release history there reads the same lines out of
	// Microsoft's cadence letters.
	type buildLine struct {
		series string
		major  int
	}
	byBuild := make(map[buildLine][]article)
	for _, a := range as {
		if a.hotpatch != "" {
			continue
		}
		for _, b := range a.builds {
			bl := buildLine{series: a.line, major: b.major}
			byBuild[bl] = append(byBuild[bl], a)
		}
	}
	for bl, group := range byBuild {
		revision := func(a article) int {
			for _, b := range a.builds {
				if b.major == bl.major {
					return b.revision
				}
			}
			return 0
		}
		// Two articles do share a revision, where Microsoft has shipped a build
		// twice off the same cadence: KB4075199 of January 18th and KB4077735 of
		// the 31st are both 10240.17741. The release date decides those, and the
		// KB number only where even that ties -- ordering by the number alone
		// would be right on both pairs this fires on by the accident that
		// Microsoft allocates them in order, and wrong the first time it does
		// not.
		slices.SortFunc(group, func(x, y article) int {
			return cmp.Or(cmp.Compare(revision(x), revision(y)), x.date.Compare(y.date), cmp.Compare(x.kbID, y.kbID))
		})
		// A KB keeps the place it is first found at. Microsoft does release one
		// again -- KB3200970 was 14393.447 on November 8th, 2016 and .448 the
		// day after -- and taken a second time it lands on the other line before
		// oneLineSince, or past the updates between, superseding them and
		// superseded by them. One found again past another update is warned
		// about.
		var listed []article
		at := make(map[string]int)
		for _, a := range group {
			if i, ok := at[a.kbID]; ok {
				if i != len(listed)-1 {
					slog.Warn("a KB listed twice on a build line with another update between, chained at the first", slog.String("series", bl.series), slog.Int("build", bl.major), slog.String("kb", a.kbID))
				}
				continue
			}
			at[a.kbID] = len(listed)
			listed = append(listed, a)
		}

		// An article released before oneLineSince links from the one before it
		// on its own line, and one released since from the latest of either:
		// the one before it by revision, and, where that is an optional one
		// released before oneLineSince, the monthly one before that as well,
		// which nothing would supersede otherwise.
		latest := make(map[bool]article)
		for _, a := range listed {
			monthly := isPatchTuesday(a.date)
			switch {
			case a.date.Before(oneLineSince):
				if older, ok := latest[monthly]; ok {
					links = append(links, link{older: older.kbID, newer: a.kbID})
				}
				latest[monthly] = a
			default:
				for _, older := range latest {
					links = append(links, link{older: older.kbID, newer: a.kbID})
				}
				latest[true], latest[false] = a, a
			}
		}
	}

	// By date for the series Microsoft numbers no builds in, within one track.
	type line struct{ series, track string }
	byLine := make(map[line][]article)
	for _, a := range as {
		if len(a.builds) > 0 || a.hotpatch != "" || a.track == trackSecurityOnly || a.track == trackUnknown {
			continue
		}
		for _, s := range a.chainLines() {
			l := line{series: s, track: a.track}
			byLine[l] = append(byLine[l], a)
		}
	}
	for _, group := range byLine {
		slices.SortFunc(group, func(x, y article) int {
			return cmp.Or(x.date.Compare(y.date), cmp.Compare(x.kbID, y.kbID))
		})
		// It is the date that links, not the article. Two of one date are
		// releases beside each other -- so ordering them by KB number and
		// joining them asserts a replacement between updates that shipped the
		// same morning, which of 2,149 such pairs msuc, wsusscn2 and cvrf record
		// five of. Each date links to the one before it instead.
		//
		// Which of them link is then a question, because a date that ships twice
		// is a directory holding two lines rather than one line shipping twice.
		// dotnetframework/windows-11/22h2 ran a 22H2 and a 23H2 package side by
		// side through September and October 2023 before merging them back, and
		// joining every article of one date to every article of the next crosses
		// them: msuc records KB5028948 superseded by the 22H2 of September and
		// not the 23H2, and the two Octobers by neither. So where a date holds
		// more than one, the products their titles name decide.
		//
		// Where a date holds one, it links whatever it is called. The directory
		// is the line and the title drifts along it -- "Microsoft server
		// operating system version 21H2" became "Windows Server 2022" between
		// two consecutive articles of one chain, an edge msuc records and
		// comparing products would refuse. The bare dotnetframework line, whose
		// directory names no product, is grouped by the releases its titles name
		// instead (see chainLines), so there every article of a group names its
		// release.
		days := dates(group)
		for i := 1; i < len(days); i++ {
			prev, cur := days[i-1], days[i]
			for _, older := range prev {
				for _, newer := range cur {
					if len(prev) > 1 || len(cur) > 1 {
						if !sameLine(older, newer) {
							continue
						}
					}
					links = append(links, link{older: older.kbID, newer: newer.kbID})
				}
			}
		}
	}

	// Across tracks, within one month: the rollup carries what the Security-only
	// update of that month carries, so it supersedes it. This is the edge msuc
	// synthesises rather than reads, for the same reason.
	type month struct {
		series string
		year   int
		month  int
	}
	byMonth := make(map[month][]article)
	for _, a := range as {
		if len(a.builds) > 0 || a.hotpatch != "" {
			continue
		}
		for _, s := range a.chainLines() {
			m := month{series: s, year: a.date.Year(), month: int(a.date.Month())}
			byMonth[m] = append(byMonth[m], a)
		}
	}
	for m, group := range byMonth {
		for _, older := range group {
			switch older.track {
			case trackSecurityOnly:
				// The rollup of the same month carries the same fixes.
				for _, newer := range group {
					if newer.track == trackRollup {
						links = append(links, link{older: older.kbID, newer: newer.kbID})
					}
				}
			case trackPreview:
				// A preview is of the month that follows it, and that month's
				// rollup is what ships it for real.
				next := m
				if next.month++; next.month > 12 {
					next.year, next.month = next.year+1, 1
				}
				for _, newer := range byMonth[next] {
					if newer.track == trackRollup {
						links = append(links, link{older: older.kbID, newer: newer.kbID})
					}
				}
			}
		}
	}

	kbs := make(map[string]*microsoftkbTypes.KB, len(as))
	for _, a := range as {
		kb, ok := kbs[a.kbID]
		if !ok {
			kb = &microsoftkbTypes.KB{
				KBID: a.kbID,
				URL:  a.url,
				DataSource: sourceTypes.Source{
					ID: sourceTypes.MicrosoftServicing,
				},
			}
			kbs[a.kbID] = kb
		}
		if !slices.Contains(kb.Products, a.line) {
			kb.Products = append(kb.Products, a.line)
		}
		if !slices.Contains(kb.DataSource.Raws, a.raw) {
			kb.DataSource.Raws = append(kb.DataSource.Raws, a.raw)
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
	return out
}

// contain records what a .NET Framework update is made of: the update
// supersedes each of its individual updates, as a Security-only update is
// superseded by the rollup of its month, which carries the same fixes.
//
// Since April 2026, where an article lists individual updates, cvrf names those
// as the fix rather than the update: KB5137284 for .NET Framework 3.5 and 4.8.1
// on Windows Server 2022, not KB5139776. A machine reports the update Windows
// Update installed and the individual update of the .NET version it runs, never
// that of a version it does not, so unlinked, the other stays missing on a
// machine fully up to date. So do those of the months before, which no source
// records as superseded. Linked, KB5139776 covers both of its individual
// updates and, through the series, those of every month before.
//
// That holds for the .NET versions a machine has when the update installs:
// Windows Update installs the individual updates that apply then. Once a
// version is added, it lists the latest update as missing again -- as the
// update itself, for wsusscn2 has it as a bundle whose parts carry no KB
// number -- and vuls2 takes that over the update's place among the applied, so
// that month's individual update for the version is detected again. Those of
// the months before stay covered by the updates of those months still among
// the applied, as they did when cvrf named the updates themselves, and so does
// an individual update a scan lists as missing by its own KB.
//
// Only the update's end is recorded. An individual update is not superseded by
// the update it ships in as an older update is by a newer one: a machine that
// has KB5137287 lacks nothing KB5139776 would bring it, yet a superseded_by on
// KB5137287 would read as KB5139776 still to apply. It would also fall only to
// the few individual updates that have an article of their own, as KB5023324
// does; the rest have no record here at all. KB5023324 is filed in a series of
// its own, under Azure Stack HCI, and the edge joins it to the series of the
// update listing it, Windows Server 2022's KB5023368.
//
// Nor is an individual update linked whose own article dates after the update
// listing it, or which already supersedes that update, through the series or
// the lists read before, as it may on the same date. Every list on record
// names updates of the same release or before it -- KB4524095 of October 8th,
// 2019 lists the KB4515839 of September 24th -- and an edge closing a loop
// would have each cover the other. Each update dates from its first release,
// the one listing too: the edge is the KB's, and holds for the machines that
// have it as first released as well as for those that have it as released
// again. For the same reason, an update gives an edge only to an individual
// update every release of it lists, the articles of one date taken together:
// one only a later release lists, or one a later release no longer does, or
// lists nothing at all, is left unlinked, whether it has an article of its own
// or not. Every KB released again on record lists the same updates each time;
// those whose lists differ are the same release filed twice, under Windows
// Server 2022 and Azure Stack HCI, and give the union.
//
// Neither is reported. Both are what a KB's edge cannot say, not what was read
// wrong -- the fetcher stops on a list it does not read whole -- and an
// individual update left unlinked only stays missing on a machine that has
// it, as every one did before the lists were read.
func contain(kbs []microsoftkbTypes.KB, as []article) {
	index := make(map[string]int, len(kbs))
	for i, kb := range kbs {
		index[kb.KBID] = i
	}

	// first is the date a KB came out on, where it has an article: the earliest
	// of them, as a KB released again keeps its first place in a series.
	first := make(map[string]time.Time, len(kbs))
	for _, a := range as {
		if d, ok := first[a.kbID]; !ok || a.date.Before(d) {
			first[a.kbID] = a.date
		}
	}

	// listed is what each release of a KB lists, by date: the articles of one
	// date taken together, and a release listing nothing as one that lists
	// none of the updates.
	listed := make(map[string]map[string][]string)
	for _, a := range as {
		if listed[a.kbID] == nil {
			listed[a.kbID] = make(map[string][]string)
		}
		d := a.date.Format(time.DateOnly)
		listed[a.kbID][d] = append(listed[a.kbID][d], a.individual...)
	}

	for _, a := range as {
		i, ok := index[a.kbID]
		if !ok {
			continue
		}
		for _, part := range a.individual {
			if !listedByEvery(listed[a.kbID], part) {
				continue
			}
			if d, ok := first[part]; ok && (d.After(first[a.kbID]) || supersedes(kbs, index, part, a.kbID)) {
				continue
			}

			s := microsoftkbSupersedesTypes.Supersedes{KBID: part}
			if !slices.Contains(kbs[i].Supersedes, s) {
				kbs[i].Supersedes = append(kbs[i].Supersedes, s)
			}
		}
	}
}

// listedByEvery says whether every release in releases, the updates a KB's
// releases list by date, lists part.
func listedByEvery(releases map[string][]string, part string) bool {
	for _, parts := range releases {
		if !slices.Contains(parts, part) {
			return false
		}
	}
	return true
}

// supersedes says whether the KB from supersedes the KB to, directly or through
// others, as kbs has it so far.
func supersedes(kbs []microsoftkbTypes.KB, index map[string]int, from, to string) bool {
	seen := map[string]struct{}{from: {}}
	stack := []string{from}
	for len(stack) > 0 {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		i, ok := index[cur]
		if !ok {
			continue
		}
		for _, s := range kbs[i].Supersedes {
			if s.KBID == to {
				return true
			}
			if _, ok := seen[s.KBID]; !ok {
				seen[s.KBID] = struct{}{}
				stack = append(stack, s.KBID)
			}
		}
	}
	return false
}

// chainHotpatch links a hotpatch series, as pairs of older and newer KB.
//
// A hotpatch is not a cumulative update. It patches the baseline it is
// installed over -- the cumulative update Microsoft ships every quarter, and in
// any month a fix cannot ship as a hotpatch -- and the series restarts at every
// baseline. So a hotpatch supersedes the hotpatches before it back to the last
// baseline and nothing earlier. cvrf has records for 52 of the hotpatch KBs and
// names a predecessor for 15 of them; counting the pairs whose two KBs both
// appear there:
//
//	within a quarter      20 pairs, 14 recorded
//	across a baseline     21 pairs,  0 recorded
//
// The six within a quarter it does not record are KBs it names no predecessor
// for at all, the Windows Server 2022 hotpatches of 2022 and 2023 among them.
// Chained by build number instead, as the other OS series are, every one of the
// second kind would be asserted -- December's hotpatch replacing September's
// over the October baseline between them.
//
// An out-of-band hotpatch is a fix shipped over the baseline or the month's
// hotpatch -- KB5121768 installs without a restart "provided they have already
// installed the July 2026 security update KB5101650", the baseline of four days
// before -- and Microsoft calls it cumulative, with builds that keep rising
// through it: 26100.7623 at the January 2026 baseline, .7634 out-of-band, .7781
// in February. But nothing records where one sits in a chain. cvrf names a
// single predecessor per update, and for KB5084597 of March 13th, 2026 it names
// February's KB5077212 -- the predecessor of March 10th's KB5079420, not
// KB5079420 itself. It names none for the other out-of-band hotpatches, and
// for the hotpatch that follows one it names the month's monthly hotpatch or
// nothing, never the out-of-band. So an out-of-band hotpatch takes the edge
// its month's monthly one would, which is the edge cvrf records, and is
// superseded by no hotpatch.
//
// The next baseline supersedes what a quarter left standing: the monthly
// hotpatches of its last month and every out-of-band one. No source records
// that edge -- cvrf names only the cumulative update before a baseline as its
// predecessor, and the Update Catalog has no hotpatch in it -- so it is read
// from what Microsoft says of the two. A hotpatch "maintains parity with the
// content of security updates issued to in the regular non-Hotpatch Windows
// update channel", a baseline includes "all the updates in a comparable Latest
// Cumulative Update for that month" (both from
// learn.microsoft.com/windows-server/get-started/hotpatch), and those
// "supersede the previous month's updates" (from
// learn.microsoft.com/windows/deployment/windows-autopatch/manage/windows-autopatch-hotpatch-updates).
// Installing the baseline restarts the device onto it and leaves the
// hotpatches before it unneeded, which is replacement, and it is also what
// meets a fix that could not be hotpatched. The release-information extractor
// draws the same edge from the hotpatch calendars, which name the baseline's
// KB; the two agree on every one both have.
//
// A baseline article names no update (see read), so the update is, for each
// hotpatch, the cumulative one the hotpatch series' OS series released that
// day for a build the hotpatch names; see baselineSeries. A series ships to
// more than one build, and its OS series may file a separate update for each
// on the same day, so the builds of the series as a whole could find two. An
// update built below the hotpatch on a build both name cannot be what replaces
// it, and is left unchained, as the release-information extractor leaves a
// baseline built below the update before it.
func chainHotpatch(as []article, baselines map[string][]time.Time) [][2]string {
	var hs []article
	for _, a := range as {
		if a.hotpatch == hotpatchMonthly || a.hotpatch == hotpatchOutOfBand {
			hs = append(hs, a)
		}
	}

	months := func(t time.Time) int { return t.Year()*12 + int(t.Month()) - 1 }

	// quarter is which baseline an article was installed over: how many of its
	// series' baselines came out on or before it.
	quarter := func(a article) int {
		n := 0
		for _, b := range baselines[a.line] {
			if !b.After(a.date) {
				n++
			}
		}
		return n
	}

	var links [][2]string
	for _, newer := range hs {
		// The monthly hotpatches of the latest month before this one, back to
		// the baseline. Every one of them is taken, so that two of one month
		// would both be superseded rather than whichever came first.
		var olders []article
		for _, older := range hs {
			if older.hotpatch != hotpatchMonthly || older.line != newer.line || months(older.date) >= months(newer.date) || quarter(older) != quarter(newer) {
				continue
			}
			switch {
			case len(olders) == 0 || months(older.date) > months(olders[0].date):
				olders = []article{older}
			case months(older.date) == months(olders[0].date):
				olders = append(olders, older)
			}
		}
		if len(olders) == 0 {
			continue
		}
		// A baseline comes at least once a quarter, so two hotpatches of one
		// baseline further apart than that have one between them that went
		// unread -- an article missing, or titled without "baseline". Linking
		// them would assert the edge this exists to refuse. Every pair on
		// record is a month apart; a gap of two is let through, which a single
		// unread baseline between two hotpatch months also produces.
		if months(newer.date)-months(olders[0].date) > 2 {
			slog.Warn("hotpatches further apart than a quarter with no baseline between them, left unlinked", slog.String("series", newer.line), slog.String("older", olders[0].raw), slog.String("newer", newer.raw))
			continue
		}
		for _, older := range olders {
			links = append(links, [2]string{older.kbID, newer.kbID})
		}
	}

	// Forward to the next baseline, from the monthly hotpatches of its
	// quarter's last month and every out-of-band one.
	type quarterEnd struct {
		line string
		date time.Time
	}
	ends := make(map[quarterEnd][]article)
	for _, a := range hs {
		var next time.Time
		for _, b := range baselines[a.line] {
			if b.After(a.date) && (next.IsZero() || b.Before(next)) {
				next = b
			}
		}
		if next.IsZero() {
			continue
		}
		e := quarterEnd{line: a.line, date: next}
		ends[e] = append(ends[e], a)
	}
	// In a fixed order, so that the warnings baselineKB gives come out the
	// same from run to run.
	keys := slices.SortedFunc(maps.Keys(ends), func(x, y quarterEnd) int {
		return cmp.Or(cmp.Compare(x.line, y.line), x.date.Compare(y.date))
	})
	for _, e := range keys {
		group := ends[e]
		last := 0
		for _, a := range group {
			if a.hotpatch == hotpatchMonthly {
				last = max(last, months(a.date))
			}
		}
		for _, a := range group {
			if a.hotpatch == hotpatchMonthly && months(a.date) != last {
				continue
			}
			kbID, ok := baselineKB(as, e.line, e.date, a)
			if !ok {
				continue
			}
			links = append(links, [2]string{a.kbID, kbID})
		}
	}

	return links
}

// baselineSeries is the OS series that files the cumulative update a hotpatch
// series takes as its baseline, keyed by the hotpatch series' product: the
// last segment of os/hotpatch/windows-server-2025 and of
// os/hotpatch/preview/windows-11. Windows Server 2025 and Windows 11 24H2 share
// the build 26100, so the product has to choose the series; the build alone
// would find both. The Azure Automanage preview ran on build 17784, which no
// OS series files a cumulative update for, and is mapped to none.
var baselineSeries = map[string]string{
	"windows-11":                      "os/windows-11",
	"windows-server-2022":             "os/windows-server",
	"windows-server-2025":             "os/windows-server",
	"azure-automanage-windows-server": "",
}

// baselineKB is the KB of the cumulative update that replaces hotpatch h at
// the baseline its series took on date: the one the series' OS series
// released that day for a build h names, built at or above h on each build
// both name.
func baselineKB(as []article, line string, date time.Time, h article) (string, bool) {
	product := line[strings.LastIndex(line, "/")+1:]
	target, ok := baselineSeries[product]
	if !ok {
		slog.Warn("no OS series known for hotpatch series, baseline left unchained", slog.String("series", line), slog.String("date", date.Format(time.DateOnly)))
		return "", false
	}
	if target == "" {
		slog.Debug("no OS series files the baseline of hotpatch series", slog.String("series", line), slog.String("date", date.Format(time.DateOnly)))
		return "", false
	}

	named := func(b build) bool {
		return slices.ContainsFunc(h.builds, func(hb build) bool { return hb.major == b.major })
	}
	var found []article
	for _, a := range as {
		if a.hotpatch != "" || a.line != target || !a.date.Equal(date) || slices.ContainsFunc(found, func(f article) bool { return f.kbID == a.kbID }) {
			continue
		}
		if slices.ContainsFunc(a.builds, named) {
			found = append(found, a)
		}
	}
	if len(found) != 1 {
		slog.Warn("unexpected cumulative updates for hotpatch baseline, baseline left unchained", slog.String("series", line), slog.String("date", date.Format(time.DateOnly)), slog.String("os_series", target), slog.String("hotpatch", h.kbID), slog.Any("kbs", func() []string {
			kbIDs := make([]string, 0, len(found))
			for _, f := range found {
				kbIDs = append(kbIDs, f.kbID)
			}
			return kbIDs
		}()))
		return "", false
	}
	for _, b := range found[0].builds {
		for _, hb := range h.builds {
			if hb.major == b.major && b.revision < hb.revision {
				slog.Warn("hotpatch baseline built below the hotpatch, baseline left unchained", slog.String("series", line), slog.String("date", date.Format(time.DateOnly)), slog.String("hotpatch", h.kbID), slog.String("baseline", found[0].kbID), slog.String("hotpatch_build", fmt.Sprintf("%d.%d", hb.major, hb.revision)), slog.String("baseline_build", fmt.Sprintf("%d.%d", b.major, b.revision)))
				return "", false
			}
		}
	}
	return found[0].kbID, true
}
