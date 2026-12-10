// Package vince extracts the CERT/CC vulnerability notes fetched by
// fetch/certcc/vince: one advisory per note, and one vulnerability per CVE ID
// the note names or per vulnerability it describes without one.
//
// A note names the vendors it reached and their status, but no product or
// version to match, so nothing is detected from it. The vendor statements and
// statuses are kept as published under optional: those of a note written in
// VINCE on the advisory (vendors) and, per vulnerability, on the
// vulnerability (vendor_vuls); those of a note from before VINCE, whose status
// is per vendor only, on the advisory (vendor_records).
package vince

import (
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pkg/errors"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	referenceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/reference"
	severityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity"
	v2Types "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity/cvss/v2"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	repositoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource/repository"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls-data-update/pkg/extract/util"
	utilfilepath "github.com/MaineK00n/vuls-data-update/pkg/extract/util/filepath"
	utilgit "github.com/MaineK00n/vuls-data-update/pkg/extract/util/git"
	utiljson "github.com/MaineK00n/vuls-data-update/pkg/extract/util/json"
	utiltime "github.com/MaineK00n/vuls-data-update/pkg/extract/util/time"
	fetchTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/certcc/vince"
)

// source names CERT/CC as the source of the references and severity made here.
const source = "kb.cert.org"

var (
	vuidPattern  = regexp.MustCompile(`^VU#\d+$`)
	cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

	// wholeURLPattern matches an entry of public that is a URL and nothing else.
	wholeURLPattern = regexp.MustCompile(`^(?:https?|ftp)://\S+$`)
	// urlPattern matches a URL in an entry of public that has text around it,
	// up to the first space, quote, angle or square bracket, where the text
	// resumes. What else of the text it takes in is trimmed by trimURL.
	urlPattern = regexp.MustCompile(`(?:https?|ftp)://[^\s"'<>\[\]]+`)
)

// cveIDFixes corrects the CVE IDs that notes misspell in a way no rule here
// recovers, keyed by note and then by the entry as the note names it, with
// surrounding whitespace trimmed. An entry fixed to "" names no CVE ID and is
// dropped. The fix is keyed on the exact entry rather than applied as a
// lenient pattern, so that a new misspelling fails the extract instead of
// being guessed at, and a fix that its note no longer needs fails it too, so
// that the fix is removed once CERT/CC corrects the note.
var cveIDFixes = map[string]map[string]string{
	// A space for the second hyphen, in cveids and in the uid of the vul.
	"VU#132380": {"CVE-2024 20659": "CVE-2024-20659"},
	// An en dash for the first hyphen.
	"VU#176301": {"CVE–2018-5399": "CVE-2018-5399"},
	// A non-breaking hyphen for the second hyphen, in cveids and in the uid of
	// the vul.
	"VU#382314": {"CVE-2025‑14302": "CVE-2025-14302"},
	// "CVE" and the rest of the ID as two entries.
	"VU#477046": {"CVE": "", "2011-3328": "CVE-2011-3328"},
	// In lowercase.
	"VU#795694": {"cve-2011-1910": "CVE-2011-1910"},
	// A space after the first hyphen, in cveids and in the uid of the vul.
	"VU#799380": {"CVE- 2020-26556": "CVE-2020-26556"},
}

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

func Extract(args string, opts ...Option) error {
	options := &options{
		dir: filepath.Join(util.CacheDir(), "extract", "certcc", "vince"),
	}

	for _, o := range opts {
		o.apply(options)
	}

	if err := util.RemoveAll(options.dir); err != nil {
		return errors.Wrapf(err, "remove %s", options.dir)
	}

	slog.Info("Extract CERT/CC VINCE Vulnerability Notes")
	if err := filepath.WalkDir(args, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}

		if filepath.Ext(path) != ".json" {
			return nil
		}

		r := utiljson.NewJSONReader()
		var fetched fetchTypes.VulnerabilityNote
		if err := r.Read(path, args, &fetched); err != nil {
			return errors.Wrapf(err, "read json %s", path)
		}

		extracted, err := extract(fetched, r.Paths())
		if err != nil {
			return errors.Wrapf(err, "extract %s", path)
		}

		p, err := utilfilepath.Join(options.dir, "data", fmt.Sprintf("%s.json", extracted.ID))
		if err != nil {
			return errors.Wrap(err, "join")
		}

		if err := util.Write(p, extracted, true); err != nil {
			return errors.Wrapf(err, "write %s", p)
		}

		return nil
	}); err != nil {
		return errors.Wrapf(err, "walk %s", args)
	}

	if err := util.Write(filepath.Join(options.dir, "datasource.json"), datasourceTypes.DataSource{
		ID:   sourceTypes.CertCCVINCE,
		Name: new("CERT/CC VINCE Vulnerability Notes"),
		Raw: func() []repositoryTypes.Repository {
			r, _ := utilgit.GetDataSourceRepository(args)
			if r == nil {
				return nil
			}
			return []repositoryTypes.Repository{*r}
		}(),
		Extracted: func() *repositoryTypes.Repository {
			if u, err := utilgit.GetOrigin(options.dir); err == nil {
				return &repositoryTypes.Repository{
					URL: u,
				}
			}
			return nil
		}(),
	}, false); err != nil {
		return errors.Wrapf(err, "write %s", filepath.Join(options.dir, "datasource.json"))
	}

	return nil
}

func extract(fetched fetchTypes.VulnerabilityNote, raws []string) (dataTypes.Data, error) {
	n := fetched.Note

	if !vuidPattern.MatchString(n.VUID) {
		return dataTypes.Data{}, errors.Errorf("unexpected vuid format. expected: %q, actual: %q", "VU#\\d+", n.VUID)
	}
	if want := strings.TrimPrefix(n.VUID, "VU#"); n.IDNumber != want {
		return dataTypes.Data{}, errors.Errorf("unexpected idnumber. expected: %q, actual: %q", want, n.IDNumber)
	}

	published, err := parseTime(n.DateFirstPublished)
	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "parse datefirstpublished")
	}
	modified, err := parseTime(n.DateUpdated)
	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "parse dateupdated")
	}

	ids := newCVEIDs(n.VUID)
	vulns, err := vulnerabilities(fetched, ids)
	if err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "vulnerabilities")
	}
	if err := ids.stale(); err != nil {
		return dataTypes.Data{}, errors.Wrap(err, "fix cve ids")
	}

	return dataTypes.Data{
		ID: dataTypes.RootID(n.VUID),
		Advisories: []advisoryTypes.Advisory{{
			Content: advisoryContentTypes.Content{
				ID:          advisoryContentTypes.AdvisoryID(n.VUID),
				Title:       n.Name,
				Description: description(n),
				Severity:    severity(n),
				References:  references(n),
				Published:   published,
				Modified:    modified,
				Optional: func() map[string]any {
					switch {
					case len(fetched.Vendors) > 0:
						return map[string]any{"vendors": fetched.Vendors}
					case len(fetched.VendorRecords) > 0:
						return map[string]any{"vendor_records": fetched.VendorRecords}
					default:
						return nil
					}
				}(),
			},
		}},
		Vulnerabilities: vulns,
		DataSource: sourceTypes.Source{
			ID:   sourceTypes.CertCCVINCE,
			Raws: raws,
		},
	}, nil
}

// vulnerabilities returns the vulnerabilities of a note: one per vul, with
// its description and the vendor statuses for it, and one per CVE ID in
// cveids that no vul names.
func vulnerabilities(fetched fetchTypes.VulnerabilityNote, ids *cveIDs) ([]vulnerabilityTypes.Vulnerability, error) {
	order := make([]vulnerabilityContentTypes.VulnerabilityID, 0, len(fetched.Vuls))
	descriptions := make(map[vulnerabilityContentTypes.VulnerabilityID]string)
	// byUID maps the uid of each vul, by which a vendor status names it, to
	// the vulnerability it is.
	byUID := make(map[string]vulnerabilityContentTypes.VulnerabilityID, len(fetched.Vuls))
	for _, v := range fetched.Vuls {
		id, err := vulID(fetched.Note.VUID, v, ids)
		if err != nil {
			return nil, errors.Wrapf(err, "vul %d", v.CaseIncrement)
		}
		byUID[v.UID] = id

		d, ok := descriptions[id]
		if !ok {
			descriptions[id] = v.Description
			order = append(order, id)
			continue
		}
		// A note may list a CVE ID twice, as VU#490028 does, which is one
		// vulnerability as long as the two tell it the same way. It takes the
		// vendor statuses of both, so a vendor may have two, as published:
		// alike but for their dates.
		if d != v.Description {
			return nil, errors.Errorf("unexpected duplicate vulnerability. %s is described more than once, differently", id)
		}
	}

	statuses := make(map[vulnerabilityContentTypes.VulnerabilityID][]fetchTypes.VendorVulStatus)
	for _, s := range fetched.VendorVuls {
		id, ok := byUID[s.Vul]
		if !ok {
			return nil, errors.Errorf("unexpected vul of a vendor status. expected: %q, actual: %q", "the uid of a vul of the note", s.Vul)
		}
		statuses[id] = append(statuses[id], s)
	}

	vs := make([]vulnerabilityTypes.Vulnerability, 0, len(order))
	for _, id := range order {
		vs = append(vs, vulnerabilityTypes.Vulnerability{
			Content: vulnerabilityContentTypes.Content{
				ID:          id,
				Description: descriptions[id],
				Optional: func() map[string]any {
					if len(statuses[id]) == 0 {
						return nil
					}
					return map[string]any{"vendor_vuls": statuses[id]}
				}(),
			},
		})
	}

	for _, e := range fetched.Note.CVEIDs {
		id, err := ids.id(e)
		if err != nil {
			return nil, errors.Wrap(err, "cveids")
		}
		if id == "" {
			continue
		}
		if _, ok := descriptions[vulnerabilityContentTypes.VulnerabilityID(id)]; ok {
			continue
		}
		descriptions[vulnerabilityContentTypes.VulnerabilityID(id)] = ""
		vs = append(vs, vulnerabilityTypes.Vulnerability{
			Content: vulnerabilityContentTypes.Content{
				ID: vulnerabilityContentTypes.VulnerabilityID(id),
			},
		})
	}

	return vs, nil
}

// vulID returns the ID of a vul: the CVE ID it names or, for a vul without
// one, the ID VINCE gives it, which is the note's ID and the vul's number in
// the note.
func vulID(vuid string, v fetchTypes.NoteVulnerability, ids *cveIDs) (vulnerabilityContentTypes.VulnerabilityID, error) {
	if v.CVE == "" {
		if want := fmt.Sprintf("%s.%d", vuid, v.CaseIncrement); v.UID != want {
			return "", errors.Errorf("unexpected uid. expected: %q, actual: %q", want, v.UID)
		}
		return vulnerabilityContentTypes.VulnerabilityID(v.UID), nil
	}

	if want := fmt.Sprintf("CVE-%s", v.CVE); v.UID != want {
		return "", errors.Errorf("unexpected uid. expected: %q, actual: %q", want, v.UID)
	}
	id, err := ids.id(v.UID)
	if err != nil {
		return "", errors.Wrap(err, "uid")
	}
	if id == "" {
		return "", errors.Errorf("unexpected uid. expected: %q, actual: %q", "a CVE ID", v.UID)
	}
	return vulnerabilityContentTypes.VulnerabilityID(id), nil
}

// cveIDs turns the entries in which a note names CVE IDs into CVE IDs, and
// tells whether every fix for the note was applied.
type cveIDs struct {
	vuid    string
	fixes   map[string]string
	applied map[string]struct{}
}

func newCVEIDs(vuid string) *cveIDs {
	return &cveIDs{
		vuid:    vuid,
		fixes:   cveIDFixes[vuid],
		applied: make(map[string]struct{}),
	}
}

// id returns the CVE ID an entry names, or "" for an entry that names none:
// an empty one, which a note from before VINCE without a CVE ID holds, or one
// that its fix drops.
func (c *cveIDs) id(entry string) (string, error) {
	s := strings.TrimSpace(entry)
	if fixed, ok := c.fixes[s]; ok {
		c.applied[s] = struct{}{}
		return fixed, nil
	}
	if s == "" {
		return "", nil
	}
	// A CVE ID that was still a candidate before October 2005 was named CAN-,
	// and is now the CVE ID of the same number.
	if rest, ok := strings.CutPrefix(s, "CAN-"); ok {
		s = fmt.Sprintf("CVE-%s", rest)
	}
	if !cveIDPattern.MatchString(s) {
		return "", errors.Errorf("unexpected CVE ID format. expected: %q, actual: %q", "CVE-yyyy-\\d{4,}", entry)
	}
	return s, nil
}

// stale returns an error for a fix for the note that was not applied, as the
// note no longer names what it fixes.
func (c *cveIDs) stale() error {
	for _, e := range slices.Sorted(maps.Keys(c.fixes)) {
		if _, ok := c.applied[e]; !ok {
			return errors.Errorf("unexpected CVE IDs of %s. expected: %q among them, actual: none; the CVE ID fix is stale", c.vuid, e)
		}
	}
	return nil
}

// description returns the text of a note. The overview of a note written in
// VINCE is the whole of it. That of a note from before VINCE sums up the
// description after it, which alone tells which of the note's CVEs is which
// issue, as the vuls of such a note have no description of their own. The two
// are given one after the other, as the note's page gives them, and either
// stands alone when the other is empty.
func description(n fetchTypes.VUReport) string {
	if n.VulNote != nil {
		return n.Overview
	}
	return strings.Join(slices.DeleteFunc([]string{n.Overview, n.CleanDesc}, func(s string) bool { return s == "" }), "\n\n")
}

// severity returns the CVSS v2 base metrics of a note, which notes from
// before VINCE give, as do some written in VINCE. A metric that is not scored
// is "--", and a note scored on none of them may hold "N/A" instead: such a
// vector has no score and is not used.
//
// The vector is of the base metrics alone, so the temporal and environmental
// scores Parse gives are those of metrics not defined, which are the base
// score again, as for any source that gives a base vector. CERT/CC's own,
// which differ, stay in the raw note: they were scored with an exploitability
// metric that the API does not serve (cvss_exploitablity is null in every
// note), so no vector made of what it serves scores them.
func severity(n fetchTypes.VUReport) []severityTypes.Severity {
	if n.CVSSBaseVector == "" || n.CVSSBaseVector == "N/A" || strings.Contains(n.CVSSBaseVector, ":--") {
		return nil
	}

	v2, err := v2Types.Parse(n.CVSSBaseVector)
	if err != nil {
		slog.Warn("a CVSS v2 base vector that does not parse is left out", slog.String("id", n.VUID), slog.String("vector", n.CVSSBaseVector), slog.Any("err", err))
		return nil
	}
	return []severityTypes.Severity{{
		Type:   severityTypes.SeverityTypeCVSSv2,
		Source: source,
		CVSSv2: v2,
	}}
}

// references returns the note's page and each URL in its public references.
// An entry of public is a URL, taken as published, or a URL with text around
// it, which is taken up to where the text resumes. A URL taken as published
// keeps its last character even when that is punctuation, which may belong to
// it (the period ending the text fragment in VU#915947) or not (the comma
// after VU#37828's): nothing in the entry tells which. An entry of text alone,
// such as a heading for the URLs after it or the rest of a URL broken over two
// entries, makes no reference: it is logged, and stays in the raw note.
func references(n fetchTypes.VUReport) []referenceTypes.Reference {
	refs := []referenceTypes.Reference{{
		Source: source,
		URL:    fmt.Sprintf("https://kb.cert.org/vuls/id/%s", n.IDNumber),
	}}
	var texts []string
	for _, e := range publicEntries(n.Public) {
		e = strings.TrimSpace(e)
		us := []string{e}
		if !wholeURLPattern.MatchString(e) {
			us = urlPattern.FindAllString(e, -1)
			for i, u := range us {
				us[i] = trimURL(u)
			}
		}
		if len(us) == 0 {
			if e != "" {
				texts = append(texts, e)
			}
			continue
		}
		for _, u := range us {
			if slices.ContainsFunc(refs, func(r referenceTypes.Reference) bool { return r.URL == u }) {
				continue
			}
			refs = append(refs, referenceTypes.Reference{
				Source: source,
				URL:    u,
			})
		}
	}
	if len(texts) > 0 {
		slog.Warn("public entries without a URL are left out of the references", slog.String("id", n.VUID), slog.Any("entries", texts))
	}
	return refs
}

// trimURL cuts a URL taken from text where the text resumes: at a closing
// parenthesis that closes none opened in the URL, as in "(see https://...)",
// and before the punctuation that ends a sentence or a clause. A pair of
// parentheses in the URL, as in .../ms123456(v=vs.85), is kept.
func trimURL(u string) string {
	depth := 0
	for i, c := range u {
		switch c {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				return strings.TrimRight(u[:i], ".,;:")
			}
			depth--
		}
	}
	return strings.TrimRight(u, ".,;:")
}

// publicEntries returns the entries of public. The public of a note that
// holds one reference as a string rather than as a list is served as the list
// of its characters, which are joined back.
func publicEntries(public []string) []string {
	if len(public) > 1 && !slices.ContainsFunc(public, func(s string) bool { return utf8.RuneCountInString(s) > 1 }) {
		return []string{strings.Join(public, "")}
	}
	return public
}

// parseTime parses a date the API serves, as RFC 3339 with or without
// fractional seconds. An empty one is no date.
func parseTime(s string) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t := utiltime.Parse([]string{time.RFC3339Nano}, s)
	if t == nil {
		return nil, errors.Errorf("unexpected date format. expected: %q, actual: %q", time.RFC3339Nano, s)
	}
	return t, nil
}
