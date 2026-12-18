package unconverted_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/check/unconverted"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
)

func TestGroupOf(t *testing.T) {
	for _, r := range affectedTypes.UnconvertedReasons() {
		t.Run(string(r), func(t *testing.T) {
			if _, ok := unconverted.GroupOf(r); !ok {
				t.Errorf("GroupOf(%q) has no group: every known reason needs one", r)
			}
		})
	}

	for _, r := range []affectedTypes.UnconvertedReason{"", "a-newer-reason"} {
		t.Run(string(r), func(t *testing.T) {
			if g, ok := unconverted.GroupOf(r); ok {
				t.Errorf("GroupOf(%q) = %q, want none", r, g)
			}
		})
	}
}

func TestScan(t *testing.T) {
	happyCounts := map[affectedTypes.UnconvertedReason]int{
		affectedTypes.UnconvertedReasonNoVersion:      1,
		affectedTypes.UnconvertedReasonNoCPE:          1,
		affectedTypes.UnconvertedReasonUnknownProduct: 1,
		"a-newer-reason": 1,
		"":               1,
	}
	happyProblems := []unconverted.Record{
		{
			Path:      "data/2026/CVE-2026-0002.json",
			ID:        "CVE-2026-0002",
			Ecosystem: "cpe",
			Criterion: criterionTypes.CriterionTypeCPE,
			Package:   "cpe:2.3:a:fortinet:*:*:*:*:*:*:*:*:*",
			RangeType: "unconverted",
			Reason:    affectedTypes.UnconvertedReasonUnknownProduct,
			Published: &affectedTypes.Published{Description: "FortiExample | 7.4.3\nand later <b>"},
			Problem:   unconverted.ProblemUnexpected,
		},
		{
			Path:      "data/2026/CVE-2026-0002.json",
			ID:        "CVE-2026-0002",
			Ecosystem: "redhat:9",
			Criterion: criterionTypes.CriterionTypeVersion,
			Package:   "curl",
			RangeType: "unconverted",
			Published: &affectedTypes.Published{Fixed: "0:8.6.0-3.el9"},
			Problem:   unconverted.ProblemNoReason,
		},
		{
			Path:      "data/2026/CVE-2026-0002.json",
			ID:        "CVE-2026-0002",
			Ecosystem: "redhat:9",
			Criterion: criterionTypes.CriterionTypeVersion,
			Package:   "openssl",
			RangeType: "unconverted",
			Reason:    "a-newer-reason",
			Problem:   unconverted.ProblemUnknownReason,
		},
		{
			Path:      "data/2026/CVE-2026-0002.json",
			ID:        "CVE-2026-0002",
			Ecosystem: "redhat:9",
			Criterion: criterionTypes.CriterionTypeVersion,
			Package:   "bash",
			RangeType: "rpm",
			Reason:    affectedTypes.UnconvertedReasonNoVersion,
			Problem:   unconverted.ProblemNotUnconverted,
		},
	}

	tests := []struct {
		name    string
		args    string
		limit   int
		want    unconverted.Report
		wantErr bool
	}{
		{
			name: "happy",
			args: filepath.Join("testdata", "fixtures", "happy"),
			want: unconverted.Report{Files: 2, Counts: happyCounts, Problems: happyProblems, NumProblems: 4},
		},
		{
			name:  "happy, limited",
			args:  filepath.Join("testdata", "fixtures", "happy"),
			limit: 1,
			want:  unconverted.Report{Files: 2, Counts: happyCounts, Problems: happyProblems[:1], NumProblems: 4},
		},
		{
			name: "the payload the type names, not another",
			args: filepath.Join("testdata", "fixtures", "type"),
			want: unconverted.Report{
				Files:  1,
				Counts: map[affectedTypes.UnconvertedReason]int{"": 2},
				Problems: []unconverted.Record{
					{
						Path:      "data/2026/CVE-2026-0005.json",
						ID:        "CVE-2026-0005",
						Ecosystem: "cpe",
						Criterion: criterionTypes.CriterionTypeCPE,
						Package:   "cpe:2.3:a:example:product:*:*:*:*:*:*:*:*",
						RangeType: "unconverted",
						Problem:   unconverted.ProblemNoReason,
					},
					{
						Path:      "data/2026/CVE-2026-0005.json",
						ID:        "CVE-2026-0005",
						Ecosystem: "redhat:9",
						Criterion: criterionTypes.CriterionTypeVersion,
						Package:   "curl",
						RangeType: "unconverted",
						Problem:   unconverted.ProblemNoReason,
					},
				},
				NumProblems: 2,
			},
		},
		{
			name: "no data directory",
			args: filepath.Join("testdata", "fixtures", "no-data"),
			want: unconverted.Report{Counts: map[affectedTypes.UnconvertedReason]int{}},
		},
		{
			name:    "malformed data",
			args:    filepath.Join("testdata", "fixtures", "malformed"),
			wantErr: true,
		},
		{
			name:    "data without an ID",
			args:    filepath.Join("testdata", "fixtures", "no-id"),
			wantErr: true,
		},
		{
			name:    "datasource.json without an ID",
			args:    filepath.Join("testdata", "fixtures", "no-source-id"),
			wantErr: true,
		},
		{
			name:    "not an extracted repository",
			args:    filepath.Join("testdata", "fixtures", "not-extracted"),
			wantErr: true,
		},
		{
			name:    "no repository",
			args:    filepath.Join("testdata", "fixtures", "nonexistent"),
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := unconverted.Scan(tt.args, tt.limit)
			if (err != nil) != tt.wantErr {
				t.Errorf("Scan() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("Scan(). (-expected +got):\n%s", diff)
			}
		})
	}
}

// TestScan_symbolicLink links the happy fixture into a repository, as its
// datasource.json, as data/ itself, or as a directory or a file in it. git
// would not carry the link in a fixture, so the test makes it.
func TestScan_symbolicLink(t *testing.T) {
	happy, err := filepath.Abs(filepath.Join("testdata", "fixtures", "happy", "data"))
	if err != nil {
		t.Fatalf("abs: %v", err)
	}

	tests := []struct {
		name   string
		link   string
		target string
	}{
		{name: "datasource.json", link: "datasource.json", target: filepath.Join("..", "datasource.json")},
		{name: "data", link: "data", target: "."},
		{name: "a directory in data", link: filepath.Join("data", "2026"), target: "2026"},
		{name: "a file in data", link: filepath.Join("data", "CVE-2026-0001.json"), target: filepath.Join("2026", "CVE-2026-0001.json")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			if tt.link != "datasource.json" {
				if err := os.WriteFile(filepath.Join(root, "datasource.json"), []byte(`{"id": "test"}`), 0o644); err != nil {
					t.Fatalf("write datasource.json: %v", err)
				}
			}
			if err := os.MkdirAll(filepath.Dir(filepath.Join(root, tt.link)), 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.Symlink(filepath.Join(happy, tt.target), filepath.Join(root, tt.link)); err != nil {
				t.Fatalf("symlink: %v", err)
			}

			if _, err := unconverted.Scan(root, 0); err == nil {
				t.Error("expected error has not occurred")
			}
		})
	}
}

// TestScan_extractorGoldens holds the output of every extractor's golden test
// to what the check of an extracted repository asks of it, apart from the
// records of GroupUnexpected, which a test of that case writes on purpose: an
// unconverted record without a reason, or with a reason this build does not
// know, means an extractor leaves it unconverted without saying why.
func TestScan_extractorGoldens(t *testing.T) {
	var roots []string
	if err := filepath.WalkDir(filepath.Join("..", "..", "extract"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == "data" && strings.Contains(filepath.ToSlash(path), "/testdata/golden") {
			roots = append(roots, filepath.Dir(path))
			return filepath.SkipDir
		}
		return nil
	}); err != nil {
		t.Fatalf("walk extractor goldens: %v", err)
	}
	if len(roots) == 0 {
		t.Fatal("no extractor golden has a data directory")
	}

	for _, root := range roots {
		t.Run(filepath.ToSlash(root), func(t *testing.T) {
			r, err := unconverted.Scan(root, 0)
			if err != nil {
				t.Fatalf("Scan() error = %v", err)
			}
			for _, rec := range r.Problems {
				if rec.Problem != unconverted.ProblemUnexpected {
					t.Errorf("%s: %s criterion of %q in %s: %s (reason %q)", rec.Path, rec.Criterion, rec.Package, rec.Ecosystem, rec.Problem, rec.Reason)
				}
			}
		})
	}
}

func TestReport_WriteMarkdown(t *testing.T) {
	report := unconverted.Report{
		Files: 2,
		Counts: map[affectedTypes.UnconvertedReason]int{
			"":               1,
			"a-newer-reason": 1,
			affectedTypes.UnconvertedReasonUnknownProduct: 1,
			affectedTypes.UnconvertedReasonNoCPE:          2,
			affectedTypes.UnconvertedReasonNoVersion:      3,
		},
		Problems: []unconverted.Record{
			{
				Path:      "data/2026/CVE-2026-0002.json",
				ID:        "CVE-2026-0002",
				Ecosystem: "cpe",
				Criterion: criterionTypes.CriterionTypeCPE,
				Package:   "cpe:2.3:a:fortinet:*:*:*:*:*:*:*:*:*",
				RangeType: "unconverted",
				Reason:    affectedTypes.UnconvertedReasonUnknownProduct,
				Published: &affectedTypes.Published{Fixed: "7.4.3", Description: "FortiExample | 7.4\nand later <b> `x`", URL: "https://example.com/advisory"},
				Problem:   unconverted.ProblemUnexpected,
			},
			{
				Path:      "data/2026/CVE-2026-0002.json",
				ID:        "CVE-2026-0002",
				Ecosystem: "redhat:9",
				Criterion: criterionTypes.CriterionTypeVersion,
				Package:   "curl",
				RangeType: "unconverted",
				Problem:   unconverted.ProblemNoReason,
			},
			{
				Path:      "data/2026/CVE-2026-0002.json",
				ID:        "CVE-2026-0002",
				Ecosystem: "redhat:9",
				Criterion: criterionTypes.CriterionTypeVersion,
				Package:   "openssl",
				RangeType: "unconverted",
				Reason:    "a-newer-reason",
				Problem:   unconverted.ProblemUnknownReason,
			},
			{
				Path:      "data/2026/CVE-2026-0002.json",
				ID:        "CVE-2026-0002",
				Ecosystem: "redhat:9",
				Criterion: criterionTypes.CriterionTypeVersion,
				Package:   "bash",
				RangeType: "rpm",
				Reason:    affectedTypes.UnconvertedReasonNoVersion,
				Problem:   unconverted.ProblemNotUnconverted,
			},
		},
		NumProblems: 4,
	}
	limited := report
	limited.Problems = report.Problems[:1]

	tests := []struct {
		name   string
		report unconverted.Report
		want   string
	}{
		{
			name:   "all",
			report: report,
			want: lines(
				"## Unconverted criteria",
				"",
				"2 data files read.",
				"",
				"| Reason | Group | Criteria |",
				"| --- | --- | ---: |",
				"| `no-version` | vendor | 3 |",
				"| `no-cpe` | deferred | 2 |",
				"| `unknown-product` | unexpected | 1 |",
				"| `a-newer-reason` | - | 1 |",
				"| (none) | - | 1 |",
				"",
				"4 criteria to fix in the extractor:",
				"",
				"| ID | File | Ecosystem | Package | Reason | Published |",
				"| --- | --- | --- | --- | --- | --- |",
				"| `CVE-2026-0002` | `data/2026/CVE-2026-0002.json` | `cpe` | `cpe:2.3:a:fortinet:*:*:*:*:*:*:*:*:*` | `unknown-product` | ``fixed: 7.4.3; description: FortiExample \\| 7.4 and later <b> `x`; url: https://example.com/advisory`` |",
				"| `CVE-2026-0002` | `data/2026/CVE-2026-0002.json` | `redhat:9` | `curl` | (none) |  |",
				"| `CVE-2026-0002` | `data/2026/CVE-2026-0002.json` | `redhat:9` | `openssl` | `a-newer-reason` (unknown) |  |",
				"| `CVE-2026-0002` | `data/2026/CVE-2026-0002.json` | `redhat:9` | `bash` | `no-version` (on a `rpm` range) |  |",
			),
		},
		{
			name:   "limited",
			report: limited,
			want: lines(
				"## Unconverted criteria",
				"",
				"2 data files read.",
				"",
				"| Reason | Group | Criteria |",
				"| --- | --- | ---: |",
				"| `no-version` | vendor | 3 |",
				"| `no-cpe` | deferred | 2 |",
				"| `unknown-product` | unexpected | 1 |",
				"| `a-newer-reason` | - | 1 |",
				"| (none) | - | 1 |",
				"",
				"4 criteria to fix in the extractor:",
				"",
				"| ID | File | Ecosystem | Package | Reason | Published |",
				"| --- | --- | --- | --- | --- | --- |",
				"| `CVE-2026-0002` | `data/2026/CVE-2026-0002.json` | `cpe` | `cpe:2.3:a:fortinet:*:*:*:*:*:*:*:*:*` | `unknown-product` | ``fixed: 7.4.3; description: FortiExample \\| 7.4 and later <b> `x`; url: https://example.com/advisory`` |",
				"",
				"and 3 more.",
			),
		},
		{
			name:   "none",
			report: unconverted.Report{Counts: map[affectedTypes.UnconvertedReason]int{}},
			want: lines(
				"## Unconverted criteria",
				"",
				"0 data files read.",
				"",
				"No unconverted criteria.",
				"",
				"No criteria to fix.",
			),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var b strings.Builder
			if err := tt.report.WriteMarkdown(&b); err != nil {
				t.Fatalf("WriteMarkdown() error = %v", err)
			}
			if diff := cmp.Diff(tt.want, b.String()); diff != "" {
				t.Errorf("WriteMarkdown(). (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestReport_Err(t *testing.T) {
	problem := unconverted.Record{Path: "data/2026/CVE-2026-0002.json", ID: "CVE-2026-0002", Problem: unconverted.ProblemNoReason}

	tests := []struct {
		name   string
		report unconverted.Report
		want   string
	}{
		{
			name:   "none",
			report: unconverted.Report{Counts: map[affectedTypes.UnconvertedReason]int{"no-version": 1}},
		},
		{
			name:   "one",
			report: unconverted.Report{Problems: []unconverted.Record{problem}, NumProblems: 1},
			want:   "1 criterion to fix in the extractor",
		},
		{
			name:   "two",
			report: unconverted.Report{Problems: []unconverted.Record{problem, problem}, NumProblems: 2},
			want:   "2 criteria to fix in the extractor",
		},
		{
			name:   "past the limit",
			report: unconverted.Report{Problems: []unconverted.Record{problem}, NumProblems: 3},
			want:   "3 criteria to fix in the extractor",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.report.Err()
			switch {
			case tt.want == "" && err != nil:
				t.Errorf("Err() = %v, want nil", err)
			case tt.want != "" && err == nil:
				t.Errorf("Err() = nil, want %q", tt.want)
			case tt.want != "" && err.Error() != tt.want:
				t.Errorf("Err() = %q, want %q", err.Error(), tt.want)
			}
		})
	}
}

// lines joins the lines of a Markdown text, each ended by a line break.
func lines(ss ...string) string {
	return strings.Join(ss, "\n") + "\n"
}
