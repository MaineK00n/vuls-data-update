// Package unconverted checks the unconverted records of an extracted
// repository: the criteria an extractor recorded without being able to convert
// them, each with the reason it gave (affected.UnconvertedReason).
//
// A record whose reason says the extractor met what it does not know, a record
// without a reason, and a reason this build does not know are what the
// extractor has to be fixed for: Scan lists them, so that a check run after
// every extract keeps failing until they are converted or given a reason. The
// others are only counted.
package unconverted

import (
	"cmp"
	"encoding/json/v2"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pkg/errors"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	ccRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	affectedrangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	vcPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
)

// Group is the group of an UnconvertedReason, which says who can convert the
// record (see affected.UnconvertedReason).
type Group string

const (
	// GroupVendor: the vendor publishes nothing that converts.
	GroupVendor Group = "vendor"
	// GroupDeferred: the extractor does not convert the product yet.
	GroupDeferred Group = "deferred"
	// GroupUnexpected: the extractor met what it does not know, and has to be
	// fixed.
	GroupUnexpected Group = "unexpected"
)

// GroupOf returns the group of reason, and false for a reason this build does
// not know, the empty one included.
func GroupOf(reason affectedTypes.UnconvertedReason) (Group, bool) {
	switch reason {
	case affectedTypes.UnconvertedReasonNoVersion,
		affectedTypes.UnconvertedReasonNoActionRequired,
		affectedTypes.UnconvertedReasonNoBinaryPackage,
		affectedTypes.UnconvertedReasonNoModuleStream,
		affectedTypes.UnconvertedReasonNoRepository:
		return GroupVendor, true
	case affectedTypes.UnconvertedReasonNoComparator,
		affectedTypes.UnconvertedReasonNoCPE:
		return GroupDeferred, true
	case affectedTypes.UnconvertedReasonUnknownProduct,
		affectedTypes.UnconvertedReasonUnparseableVersion,
		affectedTypes.UnconvertedReasonMissingVersion:
		return GroupUnexpected, true
	default:
		return "", false
	}
}

// Problem says why a record has to be fixed.
type Problem string

const (
	// ProblemUnexpected: the reason is of GroupUnexpected.
	ProblemUnexpected Problem = "unexpected"
	// ProblemNoReason: the record is unconverted without a reason.
	ProblemNoReason Problem = "no-reason"
	// ProblemUnknownReason: the reason is not one this build knows.
	ProblemUnknownReason Problem = "unknown-reason"
	// ProblemNotUnconverted: the record has a reason but is not unconverted.
	ProblemNotUnconverted Problem = "not-unconverted"
)

// Record is a criterion of a data file that is unconverted or has a reason.
type Record struct {
	// Path is the data file, relative to the root of the repository.
	Path string
	// ID is the data's ID.
	ID dataTypes.RootID
	// Ecosystem is the ecosystem of the criterion's detection.
	Ecosystem ecosystemTypes.Ecosystem
	// Criterion is the type of the criterion: version or cpe.
	Criterion criterionTypes.CriterionType
	// Package is the package name of a version criterion, or the CPE of a cpe
	// criterion.
	Package string
	// RangeType is the type of the affected range of a version criterion, or
	// of the range of a cpe criterion.
	RangeType string
	// Reason is the reason the criterion gives.
	Reason affectedTypes.UnconvertedReason
	// Published is what the vendor published, as the criterion records it.
	Published *affectedTypes.Published
	// Problem says why the record has to be fixed, and is empty for a record
	// that does not have to be.
	Problem Problem
}

// Report is what Scan found in a repository.
type Report struct {
	// Files is the number of data files read.
	Files int
	// Counts is the number of unconverted records by reason, under the empty
	// reason for those without one.
	Counts map[affectedTypes.UnconvertedReason]int
	// Problems are the records that have to be fixed, in the order of the
	// data files and of the criteria in them: all of them, or the first of
	// them up to the limit Scan was given.
	Problems []Record
	// NumProblems is the number of records that have to be fixed, those past
	// the limit included.
	NumProblems int
}

// Scan reads every data file of the extracted repository at root (the JSON
// files under data/) and reports its unconverted records. root must hold the
// datasource.json every extractor writes, a regular file that names the
// source, so that a
// path to anything else (a raw repository, the directory above) is an error
// rather than a repository with nothing to fix. A repository with no data
// directory has no records, as one of a source without criteria does. A file
// that cannot be read as data, or that reads as a record without an ID, is an
// error. So is a data/ that is not a directory, and anything in it but
// directories and regular files: WalkDir reads no further than a symbolic
// link, which would leave a repository with criteria to fix reading as one
// with none, a named pipe would block the read, and no extractor writes
// either.
//
// It keeps the first limit records to fix, or all of them when limit is 0 or
// less, and counts them all, so that a repository with many, such as one
// extracted before the extractors gave a reason, keeps no more of them than its
// report lists.
func Scan(root string, limit int) (Report, error) {
	if err := checkDataSource(filepath.Join(root, "datasource.json")); err != nil {
		return Report{}, errors.Wrap(err, "read datasource.json, which an extracted repository has")
	}

	r := Report{Counts: make(map[affectedTypes.UnconvertedReason]int)}

	dir := filepath.Join(root, "data")
	info, err := os.Lstat(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return r, nil
		}
		return Report{}, errors.Wrapf(err, "lstat %s", dir)
	}
	if !info.IsDir() {
		return Report{}, errors.Errorf("unexpected type of %s. expected: %q, actual: %q", dir, "directory", fileKind(info.Mode()))
	}

	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return errors.Errorf("unexpected type of %s. expected: %q, actual: %q", path, []string{"directory", "file"}, fileKind(d.Type()))
		}
		if d.IsDir() || filepath.Ext(path) != ".json" {
			return nil
		}

		rel, err := filepath.Rel(root, path)
		if err != nil {
			return errors.Wrapf(err, "rel %s", path)
		}

		f, err := os.Open(path)
		if err != nil {
			return errors.Wrapf(err, "open %s", path)
		}
		defer f.Close()

		var data dataTypes.Data
		if err := json.UnmarshalRead(f, &data); err != nil {
			return errors.Wrapf(err, "decode %s", path)
		}
		// null, {} or an object of other members decode as an empty record,
		// which would count as read with nothing to check.
		if data.ID == "" {
			return errors.Errorf("unexpected ID of %s. expected: %q, actual: %q", path, "non-empty", data.ID)
		}
		r.Files++

		for _, det := range data.Detections {
			for _, cond := range det.Conditions {
				walk(cond.Criteria, func(c criterionTypes.Criterion) {
					rec, ok := record(c)
					if !ok {
						return
					}
					rec.Path = filepath.ToSlash(rel)
					rec.ID = data.ID
					rec.Ecosystem = det.Ecosystem
					if rec.Problem != ProblemNotUnconverted {
						r.Counts[rec.Reason]++
					}
					if rec.Problem != "" {
						r.NumProblems++
						if limit <= 0 || len(r.Problems) < limit {
							r.Problems = append(r.Problems, rec)
						}
					}
				})
			}
		}
		return nil
	}); err != nil {
		return Report{}, errors.Wrapf(err, "walk %s", dir)
	}

	return r, nil
}

// checkDataSource reads the datasource.json at path, which names the source of
// an extracted repository.
func checkDataSource(path string) error {
	// A named pipe would block the read, and a symbolic link would take the
	// datasource.json of another repository for this one's.
	info, err := os.Lstat(path)
	if err != nil {
		return errors.Wrapf(err, "lstat %s", path)
	}
	if !info.Mode().IsRegular() {
		return errors.Errorf("unexpected type of %s. expected: %q, actual: %q", path, "file", fileKind(info.Mode()))
	}

	f, err := os.Open(path)
	if err != nil {
		return errors.Wrapf(err, "open %s", path)
	}
	defer f.Close()

	var ds datasourceTypes.DataSource
	if err := json.UnmarshalRead(f, &ds); err != nil {
		return errors.Wrapf(err, "decode %s", path)
	}
	if ds.ID == "" {
		return errors.Errorf("unexpected ID of %s. expected: %q, actual: %q", path, "non-empty", ds.ID)
	}
	return nil
}

// fileKind names the type of a file for an error.
func fileKind(m fs.FileMode) string {
	switch {
	case m&fs.ModeSymlink != 0:
		return "symbolic link"
	case m&fs.ModeNamedPipe != 0:
		return "named pipe"
	case m.IsDir():
		return "directory"
	case m.IsRegular():
		return "file"
	default:
		return m.Type().String()
	}
}

func walk(ca criteriaTypes.Criteria, fn func(criterionTypes.Criterion)) {
	for _, c := range ca.Criterias {
		walk(c, fn)
	}
	for _, c := range ca.Criterions {
		fn(c)
	}
}

// record returns the Record of a criterion that is unconverted or has a
// reason, without its location, and false for any other. It reads the payload
// that the criterion's type names, as Criterion.Accept does, whatever other
// payload it carries.
func record(c criterionTypes.Criterion) (Record, bool) {
	var (
		rec         Record
		unconverted bool
	)
	switch c.Type {
	case criterionTypes.CriterionTypeVersion:
		if c.Version == nil || c.Version.Affected == nil {
			return Record{}, false
		}
		rec = Record{
			Criterion: criterionTypes.CriterionTypeVersion,
			Package:   packageName(c.Version.Package),
			RangeType: string(c.Version.Affected.Type),
			Reason:    c.Version.Affected.Reason,
			Published: c.Version.Affected.Published,
		}
		unconverted = c.Version.Affected.Type == affectedrangeTypes.RangeTypeUnconverted
	case criterionTypes.CriterionTypeCPE:
		if c.CPE == nil || c.CPE.Range == nil {
			return Record{}, false
		}
		rec = Record{
			Criterion: criterionTypes.CriterionTypeCPE,
			Package:   string(c.CPE.CPE),
			RangeType: string(c.CPE.Range.Type),
			Reason:    c.CPE.Range.Reason,
			Published: c.CPE.Range.Published,
		}
		unconverted = c.CPE.Range.Type == ccRangeTypes.RangeTypeUnconverted
	default:
		return Record{}, false
	}

	if !unconverted && rec.Reason == "" {
		return Record{}, false
	}

	switch g, ok := GroupOf(rec.Reason); {
	case !unconverted:
		rec.Problem = ProblemNotUnconverted
	case rec.Reason == "":
		rec.Problem = ProblemNoReason
	case !ok:
		rec.Problem = ProblemUnknownReason
	case g == GroupUnexpected:
		rec.Problem = ProblemUnexpected
	}
	return rec, true
}

// packageName returns the name of the payload that the package's type names,
// as Package.Accept reads it, whatever other payload it carries.
func packageName(p vcPackageTypes.Package) string {
	switch {
	case p.Type == vcPackageTypes.PackageTypeBinary && p.Binary != nil:
		return p.Binary.Name
	case p.Type == vcPackageTypes.PackageTypeSource && p.Source != nil:
		return p.Source.Name
	case p.Type == vcPackageTypes.PackageTypeLanguage && p.Language != nil:
		return p.Language.Name
	default:
		return ""
	}
}

// Err returns an error saying how many criteria the extractor has to be fixed
// for, and nil when there are none.
func (r Report) Err() error {
	if r.NumProblems == 0 {
		return nil
	}
	return errors.Errorf("%d %s to fix in the extractor", r.NumProblems, criteria(r.NumProblems))
}

// criteria is the noun for n criteria.
func criteria(n int) string {
	if n == 1 {
		return "criterion"
	}
	return "criteria"
}

// WriteMarkdown writes the report to w in Markdown: the number of data files
// read, the number of unconverted records by reason, then the records to fix
// that the report keeps (see Scan). What a value of the data reads
// as is put in a code span, so that it shows as it is: a CPE's asterisks are no
// emphasis, and the vendor's text is no HTML or link.
func (r Report) WriteMarkdown(w io.Writer) error {
	var b strings.Builder

	b.WriteString("## Unconverted criteria\n\n")
	fmt.Fprintf(&b, "%d data files read.\n\n", r.Files)

	if len(r.Counts) == 0 {
		b.WriteString("No unconverted criteria.\n")
	} else {
		b.WriteString("| Reason | Group | Criteria |\n| --- | --- | ---: |\n")
		for _, reason := range slices.SortedFunc(maps.Keys(r.Counts), compareReason) {
			name, group := "(none)", "-"
			if reason != "" {
				name = code(string(reason))
			}
			if g, ok := GroupOf(reason); ok {
				group = string(g)
			}
			fmt.Fprintf(&b, "| %s | %s | %d |\n", name, group, r.Counts[reason])
		}
	}

	if r.NumProblems == 0 {
		b.WriteString("\nNo criteria to fix.\n")
	} else {
		fmt.Fprintf(&b, "\n%d %s to fix in the extractor:\n\n", r.NumProblems, criteria(r.NumProblems))
		b.WriteString("| ID | File | Ecosystem | Package | Reason | Published |\n| --- | --- | --- | --- | --- | --- |\n")
		for _, rec := range r.Problems {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", code(string(rec.ID)), code(rec.Path), code(string(rec.Ecosystem)), code(rec.Package), reasonCell(rec), code(publishedText(rec.Published)))
		}
		if n := r.NumProblems - len(r.Problems); n > 0 {
			fmt.Fprintf(&b, "\nand %d more.\n", n)
		}
	}

	if _, err := io.WriteString(w, b.String()); err != nil {
		return errors.Wrap(err, "write report")
	}
	return nil
}

// compareReason orders the reasons as the vocabulary does, the empty one last.
func compareReason(x, y affectedTypes.UnconvertedReason) int {
	return cmp.Or(
		cmp.Compare(boolInt(x == ""), boolInt(y == "")),
		x.Compare(y),
	)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func reasonCell(rec Record) string {
	switch rec.Problem {
	case ProblemNoReason:
		return "(none)"
	case ProblemUnknownReason:
		return fmt.Sprintf("%s (unknown)", code(string(rec.Reason)))
	case ProblemNotUnconverted:
		return fmt.Sprintf("%s (on a %s range)", code(string(rec.Reason)), code(rec.RangeType))
	default:
		return code(string(rec.Reason))
	}
}

func publishedText(p *affectedTypes.Published) string {
	if p == nil {
		return ""
	}
	ss := make([]string, 0, 3)
	if p.Fixed != "" {
		ss = append(ss, fmt.Sprintf("fixed: %s", p.Fixed))
	}
	if p.Description != "" {
		ss = append(ss, fmt.Sprintf("description: %s", p.Description))
	}
	if p.URL != "" {
		ss = append(ss, fmt.Sprintf("url: %s", p.URL))
	}
	return strings.Join(ss, "; ")
}

// code puts s in a code span that stays within one cell of a Markdown table,
// and returns nothing for an empty s. A line break would end the row, so it
// becomes a space, and a pipe would end the cell, even in a code span, so it
// is escaped. The span's backticks outnumber any run of them in s, with a space
// inside them where s starts or ends with a backtick or a space, which the
// span drops.
func code(s string) string {
	if s == "" {
		return ""
	}
	s = strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ", "|", `\|`).Replace(s)

	longest, run := 0, 0
	for _, c := range s {
		if c != '`' {
			run = 0
			continue
		}
		run++
		longest = max(longest, run)
	}
	fence := strings.Repeat("`", longest+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") {
		s = " " + s + " "
	}
	return fence + s + fence
}
