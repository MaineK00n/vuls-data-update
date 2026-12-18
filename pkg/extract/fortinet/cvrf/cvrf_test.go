package cvrf_test

import (
	"maps"
	"regexp"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/fortinet/cvrf"
	"github.com/MaineK00n/vuls-data-update/pkg/extract/fortinet/internal/product"
	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	ccTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion"
	ccRangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
	fixstatusTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/fixstatus"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
	cvrfTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/fortinet/cvrf"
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
			args:   "./testdata/fixtures",
			golden: "./testdata/golden",
		},
		{
			name:   "unconvertible affected products beside a comparable version",
			args:   "./testdata/fixtures-unconvertible-affected",
			golden: "./testdata/golden-unconvertible-affected",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			err := cvrf.Extract(tt.args, cvrf.WithDir(dir))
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

func TestKnownAffectedCriteriaProductReference(t *testing.T) {
	tests := []struct {
		name      string
		productID string
		prodMap   map[string]cvrf.ProductVersion
		wantErr   bool
	}{
		{
			name:      "known product, concrete version",
			productID: "FortiOS-7.4.3",
			prodMap:   map[string]cvrf.ProductVersion{"FortiOS-7.4.3": cvrf.NewProductVersion("FortiOS", "7.4.3")},
		},
		{
			name:      "product_id absent from tree → hard error",
			productID: "FortiOS-7.4.3",
			prodMap:   map[string]cvrf.ProductVersion{},
			wantErr:   true,
		},
		{
			name:      "product_id under a product without a name → hard error",
			productID: "FortiOS-7.4.3",
			prodMap:   map[string]cvrf.ProductVersion{"FortiOS-7.4.3": cvrf.NewProductVersion("  ", "7.4.3")},
			wantErr:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := cvrf.KnownAffectedCriteria("FG-IR-99-001", []string{tt.productID}, tt.prodMap)
			if (err != nil) != tt.wantErr {
				t.Errorf("KnownAffectedCriteria(%q) error = %v, wantErr %v", tt.productID, err, tt.wantErr)
			}
		})
	}
}

// A concrete version is baked as Fortinet's release notes spell it: the
// misspellings the advisories give FortiSASE releases are respelled, since a
// baked version is matched by CPE name.
func TestKnownAffectedCriteria(t *testing.T) {
	tests := []struct {
		name       string
		productIDs []string
		prodMap    map[string]cvrf.ProductVersion
		want       criteriaTypes.Criteria
	}{
		{
			// A version the product's comparator does not parse is kept as
			// published, as is a product the whitelist does not name.
			name:       "version that does not parse and unknown product kept unconverted",
			productIDs: []string{"FortiOS-7.x", "FortiFoo-1.0"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiOS-7.x":  cvrf.NewProductVersion("FortiOS", "7.x"),
				"FortiFoo-1.0": cvrf.NewProductVersion("FortiFoo", "1.0"),
			},
			want: criteriaTypes.Criteria{
				Operator:   criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{product.UnconvertedCriterion("FortiOS", "7.x"), product.UnconvertedCriterion("FortiFoo", "1.0")},
			},
		},
		{
			// Only a train that parses is dropped: one beside a version kept
			// unconverted adds nothing.
			name:       "train dropped beside a version kept unconverted",
			productIDs: []string{"FortiOS-7.0", "FortiOS-unknown"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiOS-7.0":     cvrf.NewProductVersion("FortiOS", "7.0"),
				"FortiOS-unknown": cvrf.NewProductVersion("FortiOS", "unknown"),
			},
			want: criteriaTypes.Criteria{
				Operator:   criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{product.UnconvertedCriterion("FortiOS", "unknown")},
			},
		},
		{
			// The product name is stripped only when a space follows it: a
			// branch that runs on past it is recorded whole, as published.
			name:       "branch that runs on past the product name kept whole",
			productIDs: []string{"FortiOS-6K7K-7.0.4"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiOS-6K7K-7.0.4": cvrf.NewProductVersion("FortiOS", "FortiOS-6K7K 7.0.4"),
			},
			want: criteriaTypes.Criteria{
				Operator:   criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{product.UnconvertedCriterion("", "FortiOS-6K7K 7.0.4")},
			},
		},
		{
			// A branch that runs on past the name converts when the rest is
			// a release of the product.
			name:       "product name run on into a release stripped",
			productIDs: []string{"FortiOS-7.0.4"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiOS-7.0.4": cvrf.NewProductVersion("FortiOS", "FortiOS7.0.4"),
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
						CPEMatches: []ccTypes.CPE{"cpe:2.3:o:fortinet:fortios:7.0.4:*:*:*:*:*:*:*"},
					},
				}},
			},
		},
		{
			// The product name is stripped as it resolves, trimmed.
			name:       "padded product name stripped",
			productIDs: []string{"FortiOS-7.0.4"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiOS-7.0.4": cvrf.NewProductVersion("FortiOS ", "FortiOS 7.0.4"),
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
						CPEMatches: []ccTypes.CPE{"cpe:2.3:o:fortinet:fortios:7.0.4:*:*:*:*:*:*:*"},
					},
				}},
			},
		},
		{
			// Any Unicode space separates the version from the name.
			name:       "product name stripped before a no-break space",
			productIDs: []string{"FortiOS-7.0.4"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiOS-7.0.4": cvrf.NewProductVersion("FortiOS", "FortiOS\u00a07.0.4"),
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
						CPEMatches: []ccTypes.CPE{"cpe:2.3:o:fortinet:fortios:7.0.4:*:*:*:*:*:*:*"},
					},
				}},
			},
		},
		{
			name:       "FortiSASE misspellings respelled",
			productIDs: []string{"FortiSASE-26.3.1_a", "FortiSASE-24.4.b1", "FortiSASE-25.2.a"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiSASE-26.3.1_a": cvrf.NewProductVersion("FortiSASE", "26.3.1_a"),
				"FortiSASE-24.4.b1":  cvrf.NewProductVersion("FortiSASE", "24.4.b1"),
				"FortiSASE-25.2.a":   cvrf.NewProductVersion("FortiSASE", "25.2.a"),
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        "cpe:2.3:a:fortinet:fortisase:*:*:*:*:*:*:*:*",
						CPEMatches: []ccTypes.CPE{
							"cpe:2.3:a:fortinet:fortisase:26.3.1.a:*:*:*:*:*:*:*",
							"cpe:2.3:a:fortinet:fortisase:24.4.b.1:*:*:*:*:*:*:*",
							"cpe:2.3:a:fortinet:fortisase:25.2.a:*:*:*:*:*:*:*",
						},
					},
				}},
			},
		},
		{
			// FG-IR-22-071 lists FortiDDoS "05.01.00" beside "5.3.0": the
			// zero-padded release is baked as listed and unpadded.
			name:       "zero-padded release baked beside its unpadded spelling",
			productIDs: []string{"FortiDDoS-05.01.00", "FortiDDoS-5.3.0"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiDDoS-05.01.00": cvrf.NewProductVersion("FortiDDoS", "05.01.00"),
				"FortiDDoS-5.3.0":    cvrf.NewProductVersion("FortiDDoS", "5.3.0"),
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        "cpe:2.3:o:fortinet:fortiddos:*:*:*:*:*:*:*:*",
						CPEMatches: []ccTypes.CPE{
							"cpe:2.3:o:fortinet:fortiddos:05.01.00:*:*:*:*:*:*:*",
							"cpe:2.3:o:fortinet:fortiddos:5.1.0:*:*:*:*:*:*:*",
							"cpe:2.3:o:fortinet:fortiddos:5.3.0:*:*:*:*:*:*:*",
						},
					},
				}},
			},
		},
		{
			// A product recorded under several CPEs bakes both spellings into
			// each of them; only a numeric component's leading zeros go.
			name:       "zero-padded build of a product with several CPEs",
			productIDs: []string{"AV Engine-6.2.00137"},
			prodMap: map[string]cvrf.ProductVersion{
				"AV Engine-6.2.00137": cvrf.NewProductVersion("AV Engine", "6.2.00137"),
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterias: []criteriaTypes.Criteria{{
					Operator: criteriaTypes.CriteriaOperatorTypeOR,
					Criterions: []criterionTypes.Criterion{
						{
							Type: criterionTypes.CriterionTypeCPE,
							CPE: &ccTypes.Criterion{
								Vulnerable: true,
								FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
								CPE:        "cpe:2.3:a:fortinet:avengine:*:*:*:*:*:*:*:*",
								CPEMatches: []ccTypes.CPE{
									"cpe:2.3:a:fortinet:avengine:6.2.00137:*:*:*:*:*:*:*",
									"cpe:2.3:a:fortinet:avengine:6.2.137:*:*:*:*:*:*:*",
								},
							},
						},
						{
							Type: criterionTypes.CriterionTypeCPE,
							CPE: &ccTypes.Criterion{
								Vulnerable: true,
								FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
								CPE:        "cpe:2.3:a:fortinet:antivirus_engine:*:*:*:*:*:*:*:*",
								CPEMatches: []ccTypes.CPE{
									"cpe:2.3:a:fortinet:antivirus_engine:6.2.00137:*:*:*:*:*:*:*",
									"cpe:2.3:a:fortinet:antivirus_engine:6.2.137:*:*:*:*:*:*:*",
								},
							},
						},
					},
				}},
			},
		},
		{
			// A release listed in both spellings is not baked twice, whichever
			// spelling comes first.
			name:       "release listed padded and unpadded baked once each",
			productIDs: []string{"FortiDDoS-05.01.00", "FortiDDoS-5.1.0", "FortiDDoS-5.2.0", "FortiDDoS-05.02.00"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiDDoS-05.01.00": cvrf.NewProductVersion("FortiDDoS", "05.01.00"),
				"FortiDDoS-5.1.0":    cvrf.NewProductVersion("FortiDDoS", "5.1.0"),
				"FortiDDoS-5.2.0":    cvrf.NewProductVersion("FortiDDoS", "5.2.0"),
				"FortiDDoS-05.02.00": cvrf.NewProductVersion("FortiDDoS", "05.02.00"),
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        "cpe:2.3:o:fortinet:fortiddos:*:*:*:*:*:*:*:*",
						CPEMatches: []ccTypes.CPE{
							"cpe:2.3:o:fortinet:fortiddos:05.01.00:*:*:*:*:*:*:*",
							"cpe:2.3:o:fortinet:fortiddos:5.1.0:*:*:*:*:*:*:*",
							"cpe:2.3:o:fortinet:fortiddos:5.2.0:*:*:*:*:*:*:*",
							"cpe:2.3:o:fortinet:fortiddos:05.02.00:*:*:*:*:*:*:*",
						},
					},
				}},
			},
		},
		{
			// FG-IR-26-267 and 268 list "25.4.b_mature" beside "25.4.b": the
			// Mature-track release is read as the milestone.
			name:       "FortiSASE Mature-track milestone baked as the milestone, once",
			productIDs: []string{"FortiSASE-25.4.b_mature", "FortiSASE-25.4.b"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiSASE-25.4.b_mature": cvrf.NewProductVersion("FortiSASE", "25.4.b_mature"),
				"FortiSASE-25.4.b":        cvrf.NewProductVersion("FortiSASE", "25.4.b"),
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        "cpe:2.3:a:fortinet:fortisase:*:*:*:*:*:*:*:*",
						CPEMatches: []ccTypes.CPE{
							"cpe:2.3:a:fortinet:fortisase:25.4.b:*:*:*:*:*:*:*",
						},
					},
				}},
			},
		},
		{
			// Listed alone, the Mature-track release still bakes the milestone:
			// it is read, not dropped.
			name:       "FortiSASE Mature-track milestone listed alone baked as the milestone",
			productIDs: []string{"FortiSASE-25.4.b_mature"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiSASE-25.4.b_mature": cvrf.NewProductVersion("FortiSASE", "25.4.b_mature"),
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        "cpe:2.3:a:fortinet:fortisase:*:*:*:*:*:*:*:*",
						CPEMatches: []ccTypes.CPE{
							"cpe:2.3:a:fortinet:fortisase:25.4.b:*:*:*:*:*:*:*",
						},
					},
				}},
			},
		},
		{
			// Respelled, a misspelled release is the release listed beside it.
			name:       "release listed in both spellings baked once",
			productIDs: []string{"FortiSASE-26.3.1_a", "FortiSASE-26.3.1.a"},
			prodMap: map[string]cvrf.ProductVersion{
				"FortiSASE-26.3.1_a": cvrf.NewProductVersion("FortiSASE", "26.3.1_a"),
				"FortiSASE-26.3.1.a": cvrf.NewProductVersion("FortiSASE", "26.3.1.a"),
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{{
					Type: criterionTypes.CriterionTypeCPE,
					CPE: &ccTypes.Criterion{
						Vulnerable: true,
						FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
						CPE:        "cpe:2.3:a:fortinet:fortisase:*:*:*:*:*:*:*:*",
						CPEMatches: []ccTypes.CPE{
							"cpe:2.3:a:fortinet:fortisase:26.3.1.a:*:*:*:*:*:*:*",
						},
					},
				}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cvrf.KnownAffectedCriteria("FG-IR-99-001", tt.productIDs, tt.prodMap)
			if err != nil {
				t.Fatalf("KnownAffectedCriteria(%q) error = %v", tt.productIDs, err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("KnownAffectedCriteria(%q) (-want +got):\n%s", tt.productIDs, diff)
			}
		})
	}
}

// The only product-status type observed across the corpus is "Known
// Affected", and it must list products (resolvable in the product tree). An
// empty type falls back to the supplement table — content-only when the
// advisory has no entry there. Everything else must fail loudly rather than
// silently emit no detection: an unexpected type, a typed status listing no
// products, or products listed without a type.
func TestExtractStatusType(t *testing.T) {
	tests := []struct {
		name       string
		statusType string
		productIDs []string
		wantErr    bool
	}{
		{name: "known affected with no products → error", statusType: "Known Affected", wantErr: true},
		{name: "known affected with products but no tree → error", statusType: "Known Affected", productIDs: []string{"FortiOS-7.4.3"}, wantErr: true},
		{name: "empty (content-only)", statusType: ""},
		{name: "empty type with products → error", statusType: "", productIDs: []string{"FortiOS-7.4.3"}, wantErr: true},
		{name: "unexpected type → error", statusType: "Known Not Affected", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fetched cvrfTypes.CVRF
			fetched.DocumentTracking.Identification.ID = "FG-IR-24-001"
			fetched.Vulnerability.ProductStatuses.Status.Type = tt.statusType
			fetched.Vulnerability.ProductStatuses.Status.ProductID = tt.productIDs
			_, err := cvrf.ExtractData(fetched, nil)
			if (err != nil) != tt.wantErr {
				t.Errorf("ExtractData() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// Every non-empty CVRF vector across the corpus is a parseable CVSS 3.1 vector,
// so an empty or valid 3.1 vector are the only expected shapes; a non-3.1 or
// malformed vector fails the extract rather than being silently dropped.
func TestExtractSeverityVector(t *testing.T) {
	tests := []struct {
		name    string
		vector  string
		wantErr bool
	}{
		{name: "empty (no score)", vector: ""},
		{name: "valid 3.1", vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
		{name: "non-3.1 → error", vector: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", wantErr: true},
		{name: "malformed 3.1 → error", vector: "CVSS:3.1/not-a-vector", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fetched cvrfTypes.CVRF
			fetched.DocumentTracking.Identification.ID = "FG-IR-24-001"
			fetched.Vulnerability.CVSSScoreSets.ScoreSetV3.VectorV3 = tt.vector
			_, err := cvrf.ExtractData(fetched, nil)
			if (err != nil) != tt.wantErr {
				t.Errorf("ExtractData() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// CVRF reference values put the URL behind citation markers, inside prose, or
// in HTML wrappers; extractReferenceURLs recovers the URL from any position and
// rejects non-URL free text.
func TestExtractReferenceURLs(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		{name: "bare url", in: "https://example.com/x", want: []string{"https://example.com/x"}},
		{name: "citation marker", in: "[1] https://blog.example.com/x", want: []string{"https://blog.example.com/x"}},
		{name: "dash marker with newline", in: "- https://example.com/x\n", want: []string{"https://example.com/x"}},
		{name: "embedded in prose", in: "see the link: https://example.com/x", want: []string{"https://example.com/x"}},
		{name: "p wrapper", in: "<p>https://nvd.nist.gov/vuln/detail/CVE-2016-0723</p>", want: []string{"https://nvd.nist.gov/vuln/detail/CVE-2016-0723"}},
		{name: "a href (non-url anchor text)", in: `<a href="http://archives.neohapsis.com/x.html">Neohapsis</a>`, want: []string{"http://archives.neohapsis.com/x.html"}},
		{name: "free text", in: `Disable "Save Password" setting`, want: nil},
		{name: "empty", in: "", want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cvrf.ExtractReferenceURLs(tt.in); !slices.Equal(got, tt.want) {
				t.Errorf("ExtractReferenceURLs(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// supplementCPECriterion builds the criterion shape supplementCriteria
// emits — a vulnerable CPE criterion with fix status unknown — narrowed by
// exact-version matches and/or a range when given.
func supplementCPECriterion(cpe string, matches []ccTypes.CPE, r *ccRangeTypes.Range) criterionTypes.Criterion {
	return criterionTypes.Criterion{
		Type: criterionTypes.CriterionTypeCPE,
		CPE: &ccTypes.Criterion{
			Vulnerable: true,
			FixStatus:  &fixstatusTypes.FixStatus{Class: fixstatusTypes.ClassUnknown},
			CPE:        ccTypes.CPE(cpe),
			CPEMatches: matches,
			Range:      r,
		},
	}
}

// supplementCriteria turns supplement rows into criteria: exact versions
// bake into CPEMatches, ranges pick up the product's per-product range type,
// and an audited whole-product row emits the bare product CPE, each once per
// CPE the product may be recorded under, a row whose product has several CPEs
// being a nested OR. Everything
// malformed is a hard error rather than a silent detection gap: an unknown
// product, a non-numeric version or bound, a bound-less or inverted range
// (criterions that never match), and a whole-product row outside the audited
// allowlist (a criterion that matches everything). Most cases inject
// synthetic tables; the "production row" cases run against the embedded
// table, pinning one real row per shape in full.
func TestSupplementCriteria(t *testing.T) {
	type args struct {
		table map[string][]cvrf.SupplementProduct
		id    string
	}
	tests := []struct {
		name    string
		args    args
		want    criteriaTypes.Criteria
		wantErr bool
	}{
		{
			name: "exact versions become CPEMatches",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Versions: []string{"7.4.3", "7.4.4"}}}},
				id:    "FG-IR-24-001",
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{
					supplementCPECriterion("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", []ccTypes.CPE{
						"cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*",
						"cpe:2.3:o:fortinet:fortios:7.4.4:*:*:*:*:*:*:*",
					}, nil),
				},
			},
		},
		{
			name: "ranges carry the product's range type",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Ranges: []cvrf.SupplementRange{{GreaterEqual: "7.0.0", LessThan: "7.4.4"}}}}},
				id:    "FG-IR-24-001",
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{
					supplementCPECriterion("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", nil,
						&ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeFortinetFortiOS, GreaterEqual: "7.0.0", LessThan: "7.4.4"}),
				},
			},
		},
		{
			name: "a row with versions and ranges emits both, versions first",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Versions: []string{"7.4.3"}, Ranges: []cvrf.SupplementRange{{LessEqual: "7.0.17"}}}}},
				id:    "FG-IR-24-001",
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{
					supplementCPECriterion("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", []ccTypes.CPE{"cpe:2.3:o:fortinet:fortios:7.4.3:*:*:*:*:*:*:*"}, nil),
					supplementCPECriterion("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", nil,
						&ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeFortinetFortiOS, LessEqual: "7.0.17"}),
				},
			},
		},
		{
			// FG-IR-14-010/FortiBalancer is on the whole-product allowlist;
			// if it ever leaves, this case fails naming the pair to update.
			// (A different pair from the production-row case below, so the
			// two cases do not check the same row twice.)
			name: "audited whole-product row emits the bare product CPE",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-14-010": {{Product: "FortiBalancer"}}},
				id:    "FG-IR-14-010",
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterias: []criteriaTypes.Criteria{{
					Operator: criteriaTypes.CriteriaOperatorTypeOR,
					Criterions: []criterionTypes.Criterion{
						supplementCPECriterion("cpe:2.3:h:fortinet:fortibalancer:*:*:*:*:*:*:*:*", nil, nil),
						supplementCPECriterion("cpe:2.3:o:fortinet:fortibalancer:*:*:*:*:*:*:*:*", nil, nil),
					},
				}},
			},
		},
		{
			// Not an error — the caller falls back to content-only extraction.
			name: "advisory not in the table yields an empty criteria",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Versions: []string{"7.4.3"}}}},
				id:    "FG-IR-99-999",
			},
			want: criteriaTypes.Criteria{},
		},
		// The three production-table cases below pin one real row of each
		// shape against expectations hand-written from the advisory notes,
		// so an accidental edit to these rows fails even when it keeps the
		// shape intact (the invariant walk checks shapes, not values).
		{
			// Solutions: "5.0 branch: 5.0.13 or above / 5.2 branch: 5.2.4 or
			// above / 4.3 and lower branches are not affected".
			name: "production row: ranges (FG-IR-16-003)",
			args: args{table: cvrf.SupplementTable, id: "FG-IR-16-003"},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{
					supplementCPECriterion("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", nil,
						&ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeFortinetFortiOS, GreaterEqual: "5.0.0", LessThan: "5.0.13"}),
					supplementCPECriterion("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", nil,
						&ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeFortinetFortiOS, GreaterEqual: "5.2.0", LessThan: "5.2.4"}),
				},
			},
		},
		{
			// "FortiClientMAC 6.0.1, 6.0.2, 6.0.3 and 6.0.4" — the advisory
			// enumerates the releases, so the row does too.
			name: "production row: enumerated versions (FG-IR-19-003)",
			args: args{table: cvrf.SupplementTable, id: "FG-IR-19-003"},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterias: []criteriaTypes.Criteria{{
					Operator: criteriaTypes.CriteriaOperatorTypeOR,
					Criterions: []criterionTypes.Criterion{
						supplementCPECriterion("cpe:2.3:a:fortinet:forticlientmac:*:*:*:*:*:*:*:*", []ccTypes.CPE{
							"cpe:2.3:a:fortinet:forticlientmac:6.0.1:*:*:*:*:*:*:*",
							"cpe:2.3:a:fortinet:forticlientmac:6.0.2:*:*:*:*:*:*:*",
							"cpe:2.3:a:fortinet:forticlientmac:6.0.3:*:*:*:*:*:*:*",
							"cpe:2.3:a:fortinet:forticlientmac:6.0.4:*:*:*:*:*:*:*",
						}, nil),
						supplementCPECriterion("cpe:2.3:a:fortinet:forticlient:*:*:*:*:*:macos:*:*", []ccTypes.CPE{
							"cpe:2.3:a:fortinet:forticlient:6.0.1:*:*:*:*:macos:*:*",
							"cpe:2.3:a:fortinet:forticlient:6.0.2:*:*:*:*:macos:*:*",
							"cpe:2.3:a:fortinet:forticlient:6.0.3:*:*:*:*:macos:*:*",
							"cpe:2.3:a:fortinet:forticlient:6.0.4:*:*:*:*:macos:*:*",
						}, nil),
						supplementCPECriterion("cpe:2.3:a:fortinet:forticlient:*:*:*:*:*:mac_os_x:*:*", []ccTypes.CPE{
							"cpe:2.3:a:fortinet:forticlient:6.0.1:*:*:*:*:mac_os_x:*:*",
							"cpe:2.3:a:fortinet:forticlient:6.0.2:*:*:*:*:mac_os_x:*:*",
							"cpe:2.3:a:fortinet:forticlient:6.0.3:*:*:*:*:mac_os_x:*:*",
							"cpe:2.3:a:fortinet:forticlient:6.0.4:*:*:*:*:mac_os_x:*:*",
						}, nil),
					},
				}},
			},
		},
		{
			// Audited whole-product row (CVE rejected, FortiOS-bundle-only
			// bounds) — the bare wildcard CPE with no narrowing.
			name: "production row: audited whole product (FG-IR-16-041)",
			args: args{table: cvrf.SupplementTable, id: "FG-IR-16-041"},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterias: []criteriaTypes.Criteria{{
					Operator: criteriaTypes.CriteriaOperatorTypeOR,
					Criterions: []criterionTypes.Criterion{
						supplementCPECriterion("cpe:2.3:a:fortinet:forticlientsslvpn:*:*:*:*:*:*:*:*", nil, nil),
						supplementCPECriterion("cpe:2.3:a:fortinet:forticlient_ssl_vpn:*:*:*:*:*:*:*:*", nil, nil),
					},
				}},
			},
		},
		{
			name: "unknown product → error",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiNonexistent", Versions: []string{"1.0.0"}}}},
				id:    "FG-IR-24-001",
			},
			wantErr: true,
		},
		{
			name: "non-numeric version → error",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Versions: []string{"seven"}}}},
				id:    "FG-IR-24-001",
			},
			wantErr: true,
		},
		{
			name: "non-numeric bound → error",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Ranges: []cvrf.SupplementRange{{LessEqual: "seven"}}}}},
				id:    "FG-IR-24-001",
			},
			wantErr: true,
		},
		{
			name: "empty range → error",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Ranges: []cvrf.SupplementRange{{}}}}},
				id:    "FG-IR-24-001",
			},
			wantErr: true,
		},
		{
			name: "inverted range → error",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Ranges: []cvrf.SupplementRange{{GreaterEqual: "2.0.0", LessEqual: "1.0.0"}}}}},
				id:    "FG-IR-24-001",
			},
			wantErr: true,
		},
		{
			// Both fields of one side set: the order check reads one, Range.Accept
			// applies both.
			name: "two lower bounds → error",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Ranges: []cvrf.SupplementRange{{GreaterEqual: "7.0.0", GreaterThan: "7.5.0", LessEqual: "7.3.0"}}}}},
				id:    "FG-IR-24-001",
			},
			wantErr: true,
		},
		{
			name: "two upper bounds → error",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Ranges: []cvrf.SupplementRange{{GreaterEqual: "7.0.0", LessEqual: "7.3.0", LessThan: "7.2.0"}}}}},
				id:    "FG-IR-24-001",
			},
			wantErr: true,
		},
		{
			// Equal bounds with an exclusive side admit no version at all
			// (Range.Accept rejects the bound value for gt/lt).
			name: "equal strict bounds → error",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Ranges: []cvrf.SupplementRange{{GreaterThan: "1.0.0", LessThan: "1.0.0"}}}}},
				id:    "FG-IR-24-001",
			},
			wantErr: true,
		},
		{
			// Both sides inclusive: one version, allowed.
			name: "equal inclusive bounds → one-version range",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Ranges: []cvrf.SupplementRange{{GreaterEqual: "7.4.3", LessEqual: "7.4.3"}}}}},
				id:    "FG-IR-24-001",
			},
			want: criteriaTypes.Criteria{
				Operator: criteriaTypes.CriteriaOperatorTypeOR,
				Criterions: []criterionTypes.Criterion{
					supplementCPECriterion("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*", nil,
						&ccRangeTypes.Range{Type: ccRangeTypes.RangeTypeFortinetFortiOS, GreaterEqual: "7.4.3", LessEqual: "7.4.3"}),
				},
			},
		},
		{
			name: "equal bounds with one strict side → error",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-24-001": {{Product: "FortiOS", Ranges: []cvrf.SupplementRange{{GreaterEqual: "1.0.0", LessThan: "1.0.0"}}}}},
				id:    "FG-IR-24-001",
			},
			wantErr: true,
		},
		{
			name: "unaudited whole-product row → error",
			args: args{
				table: map[string][]cvrf.SupplementProduct{"FG-IR-99-998": {{Product: "FortiOS"}}},
				id:    "FG-IR-99-998",
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := cvrf.SupplementCriteria(tt.args.table, tt.args.id)
			if (err != nil) != tt.wantErr {
				t.Fatalf("SupplementCriteria(%q) error = %v, wantErr %v", tt.args.id, err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("(-expected +got):\n%s", diff)
			}
		})
	}
}

// The embedded supplement table is frozen curated data. Walking every entry
// exercises the builder's hard errors (unknown product, non-numeric version,
// empty or inverted range, unaudited whole-product row), and the shape
// invariants pin what those errors cannot see: each row yields exactly its
// criterions, once per CPE its product may be recorded under (one CPEMatches
// criterion when it enumerates versions, one range criterion per range, one
// bare criterion for an audited whole-product row), as a nested OR when the
// product has more than one CPE, every range criterion carries at least one bound and the
// range type the product table assigns to the row's product, no advisory
// lists a product twice, and every key is a plausible advisory ID (an ID typo
// would orphan the entry — the CVRF document it supplements could never
// reference it).
func TestSupplementTableInvariants(t *testing.T) {
	if len(cvrf.SupplementTable) == 0 {
		t.Fatal("supplement table is empty")
	}
	idRe := regexp.MustCompile(`^FG-IR-\d{2,3}-\d{3}$`)
	for _, id := range slices.Sorted(maps.Keys(cvrf.SupplementTable)) {
		t.Run(id, func(t *testing.T) {
			if !idRe.MatchString(id) {
				t.Errorf("advisory ID %q does not match the FG-IR shape", id)
			}
			rows := cvrf.SupplementTable[id]
			c, err := cvrf.SupplementCriteria(cvrf.SupplementTable, id)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if c.Operator != criteriaTypes.CriteriaOperatorTypeOR {
				t.Errorf("operator = %q, want %q", c.Operator, criteriaTypes.CriteriaOperatorTypeOR)
			}
			// Rows come out in order, a one-CPE row's criterions among the
			// criterions and a several-CPE row's as one of the nested
			// criterias, so walk both in lockstep with the rows: each
			// criterion is checked against the row that produced it, and the
			// final index comparisons subsume the count checks.
			var ci, cai int
			seen := make(map[string]bool, len(rows))
			for _, row := range rows {
				if seen[row.Product] {
					t.Errorf("duplicate product %q", row.Product)
				}
				seen[row.Product] = true
				cpes, rt, ok := product.Resolve(row.Product)
				if !ok {
					t.Fatalf("product %q not in the product table", row.Product)
				}

				n := len(row.Ranges)
				if len(row.Versions) > 0 || len(row.Ranges) == 0 {
					n++
				}
				n *= len(cpes)
				var cs []criterionTypes.Criterion
				switch len(cpes) {
				case 1:
					if ci+n > len(c.Criterions) {
						t.Fatalf("criterion count = %d, want more (missing for row %q)", len(c.Criterions), row.Product)
					}
					cs = c.Criterions[ci : ci+n]
					ci += n
				default:
					if cai >= len(c.Criterias) {
						t.Fatalf("criteria count = %d, want more (missing for row %q)", len(c.Criterias), row.Product)
					}
					ca := c.Criterias[cai]
					cai++
					if ca.Operator != criteriaTypes.CriteriaOperatorTypeOR || len(ca.Criterias) != 0 || len(ca.Criterions) != n {
						t.Fatalf("row %q: nested criteria is %q with %d criterias and %d criterions, want %q with 0 and %d", row.Product, ca.Operator, len(ca.Criterias), len(ca.Criterions), criteriaTypes.CriteriaOperatorTypeOR, n)
					}
					cs = ca.Criterions
				}

				i := 0
				next := func(cpe string) criterionTypes.Criterion {
					t.Helper()
					c := cs[i]
					i++
					if c.Type != criterionTypes.CriterionTypeCPE || c.CPE == nil {
						t.Fatalf("row %q: not a CPE criterion: %+v", row.Product, c)
					}
					if !c.CPE.Vulnerable || string(c.CPE.CPE) != cpe {
						t.Errorf("row %q: criterion CPE = %q vulnerable = %t, want %q vulnerable = true", row.Product, c.CPE.CPE, c.CPE.Vulnerable, cpe)
					}
					return c
				}
				if len(row.Versions) > 0 {
					for _, cpe := range cpes {
						c := next(cpe)
						if len(c.CPE.CPEMatches) != len(row.Versions) || c.CPE.Range != nil {
							t.Errorf("row %q: versions criterion has %d matches (want %d) and range %v (want none)", row.Product, len(c.CPE.CPEMatches), len(row.Versions), c.CPE.Range)
						}
					}
				}
				for range row.Ranges {
					for _, cpe := range cpes {
						c := next(cpe)
						r := c.CPE.Range
						if r == nil {
							t.Errorf("row %q: range criterion has no range", row.Product)
							continue
						}
						if r.GreaterEqual == "" && r.GreaterThan == "" && r.LessEqual == "" && r.LessThan == "" {
							t.Errorf("row %q: range criterion has no bounds", row.Product)
						}
						if r.Type != rt {
							t.Errorf("row %q: range type = %q, want %q", row.Product, r.Type, rt)
						}
					}
				}
				if len(row.Versions) == 0 && len(row.Ranges) == 0 {
					for _, cpe := range cpes {
						c := next(cpe)
						if len(c.CPE.CPEMatches) != 0 || c.CPE.Range != nil {
							t.Errorf("row %q: whole-product criterion carries narrowing: %+v", row.Product, c.CPE)
						}
					}
				}
			}
			if ci != len(c.Criterions) {
				t.Errorf("criterion count = %d, want %d", len(c.Criterions), ci)
			}
			if cai != len(c.Criterias) {
				t.Errorf("criteria count = %d, want %d", len(c.Criterias), cai)
			}
		})
	}
}

// Every wholeProductAudited entry must still back a live constraint-less row;
// a stale entry would silently pre-authorize a future whole-product widening
// of that (advisory, product) pair.
func TestSupplementWholeProductAuditedLive(t *testing.T) {
	for p := range cvrf.WholeProductAudited {
		ok := slices.ContainsFunc(cvrf.SupplementTable[p.Advisory], func(row cvrf.SupplementProduct) bool {
			return row.Product == p.Product && len(row.Versions) == 0 && len(row.Ranges) == 0
		})
		if !ok {
			t.Errorf("wholeProductAudited entry (%s, %s) backs no constraint-less row in the table", p.Advisory, p.Product)
		}
	}
}

// A cve[] entry is normally a bare CVE ID; the three known malformed
// FG-IR-14-010 entries are normalized by exact-string fixup, and any other
// non-bare shape must fail the extract instead of becoming a junk (or
// silently mis-normalized) vulnerability ID.
func TestExtractCVEEntries(t *testing.T) {
	tests := []struct {
		name    string
		cves    []string
		wantIDs []string
		wantErr bool
	}{
		{name: "bare id", cves: []string{"CVE-2020-12345"}, wantIDs: []string{"CVE-2020-12345"}},
		{name: "known fixup", cves: []string{"CVE-<br />2014-2722 key issue"}, wantIDs: []string{"CVE-2014-2722"}},
		{name: "fixup + bare, deduped", cves: []string{"CVE-2014-2721 password issue", "CVE-2014-2721"}, wantIDs: []string{"CVE-2014-2721"}},
		{name: "unknown malformed entry → error", cves: []string{"CVE-2020-12345 some new junk"}, wantErr: true},
		{name: "short sequence → error", cves: []string{"CVE-2014-1"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fetched cvrfTypes.CVRF
			fetched.DocumentTracking.Identification.ID = "FG-IR-24-001"
			fetched.Vulnerability.CVE = tt.cves
			data, err := cvrf.ExtractData(fetched, nil)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ExtractData() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			got := make([]string, 0, len(data.Vulnerabilities))
			for _, v := range data.Vulnerabilities {
				got = append(got, string(v.Content.ID))
			}
			if !slices.Equal(got, tt.wantIDs) {
				t.Errorf("vulnerability IDs = %q, want %q", got, tt.wantIDs)
			}
		})
	}
}

// Only a milestone with the Mature track joined by "_" is read; any other
// release or track is left for the version validation to reject.
func TestMatureTrackPattern(t *testing.T) {
	tests := []struct {
		name string
		ver  string
		want string // the milestone read, "" when the version is not read
	}{
		{name: "Mature-track milestone", ver: "25.4.b_mature", want: "25.4.b"},
		{name: "milestone", ver: "25.4.b", want: ""},
		{name: "underscore-joined hotfix", ver: "26.3.1_a", want: ""},
		{name: "track joined to a numeric release", ver: "26.2.1_mature", want: ""},
		{name: "track joined to a maintenance release of a milestone", ver: "25.4.b.1_mature", want: ""},
		{name: "another track joined to a milestone", ver: "25.4.b_feature", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			if m := cvrf.MatureTrackPattern.FindStringSubmatch(tt.ver); m != nil {
				got = m[1]
			}
			if got != tt.want {
				t.Errorf("MatureTrackPattern on %q read %q, want %q", tt.ver, got, tt.want)
			}
		})
	}
}
