package msuc_test

import (
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/microsoft/msuc"
	microsoftkbTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb"
	microsoftkbSupersededByTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb/supersededby"
	microsoftkbSupersedesTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb/supersedes"
	microsoftkbUpdateTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb/update"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
	fetchTypes "github.com/MaineK00n/vuls-data-update/pkg/fetch/microsoft/msuc"
)

func TestExtract(t *testing.T) {
	tests := []struct {
		name        string
		args        string
		concurrency int
		hasError    bool
	}{
		{
			name:        "happy",
			args:        "./testdata/fixtures/happy",
			concurrency: 2,
		},
		{
			// --concurrency 0 is clamped to one worker; with none, the
			// producer would block on the first path forever.
			name:        "zero concurrency",
			args:        "./testdata/fixtures/happy",
			concurrency: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			err := msuc.Extract(tt.args, msuc.WithDir(dir), msuc.WithConcurrency(tt.concurrency))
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

func TestDeriveCrossTrackSupersedes(t *testing.T) {
	// Silence parseMSUCUpdateGroup's slog.Warn during the "invalid month
	// digits" negative case. The warning is intentional at runtime (so an
	// operator notices if Microsoft ever publishes a malformed title), but
	// the test only asserts on edge synthesis behaviour, so the log line
	// is pure noise here.
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.DiscardHandler))
	t.Cleanup(func() { slog.SetDefault(prev) })

	type args struct {
		kbs []microsoftkbTypes.KB
	}
	tests := []struct {
		name string
		args args
		want []microsoftkbTypes.KB
	}{
		{
			name: "Preview ⊇ SecurityMonthly ⊇ SecurityOnly (Server 2008 R2 2018-02)",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "4074598",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-So", Title: "2018-02 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB4074598)"},
					},
				},
				{
					KBID: "4074594",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Sm", Title: "2018-02 Security Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB4074594)"},
					},
				},
				{
					KBID: "4075211",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Pv", Title: "2018-02 Preview of Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB4075211)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "4074594",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-Sm",
							Title:        "2018-02 Security Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB4074594)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "4075211", UpdateID: "U-Pv"}},
							Supersedes:   []microsoftkbSupersedesTypes.Supersedes{{KBID: "4074598", UpdateID: "U-So"}},
						},
					},
				},
				{
					KBID: "4074598",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-So",
							Title:        "2018-02 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB4074598)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "4074594", UpdateID: "U-Sm"}, {KBID: "4075211", UpdateID: "U-Pv"}},
						},
					},
				},
				{
					KBID: "4075211",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:   "U-Pv",
							Title:      "2018-02 Preview of Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB4075211)",
							Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "4074594", UpdateID: "U-Sm"}, {KBID: "4074598", UpdateID: "U-So"}},
						},
					},
				},
			},
		},
		{
			name: "CumulativePreview ⊇ Cumulative (Win10 1607 2019-02)",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "4480973",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-C", Title: "2019-02 Cumulative Update for Windows 10 Version 1607 for x64-based Systems (KB4480973)"},
					},
				},
				{
					KBID: "4485447",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Cp", Title: "2019-02 Cumulative Update Preview for Windows 10 Version 1607 for x64-based Systems (KB4485447)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "4480973",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-C",
							Title:        "2019-02 Cumulative Update for Windows 10 Version 1607 for x64-based Systems (KB4480973)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "4485447", UpdateID: "U-Cp"}},
						},
					},
				},
				{
					KBID: "4485447",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:   "U-Cp",
							Title:      "2019-02 Cumulative Update Preview for Windows 10 Version 1607 for x64-based Systems (KB4485447)",
							Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "4480973", UpdateID: "U-C"}},
						},
					},
				},
			},
		},
		{
			name: "different month: no cross-track edges added",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-A", Title: "2018-02 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2018-03 Preview of Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB1002)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-A", Title: "2018-02 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2018-03 Preview of Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB1002)"},
					},
				},
			},
		},
		{
			name: "different product: no cross-track edges added",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-A", Title: "2018-02 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2018-02 Preview of Monthly Quality Rollup for Windows 7 for x64-based Systems (KB1002)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-A", Title: "2018-02 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2018-02 Preview of Monthly Quality Rollup for Windows 7 for x64-based Systems (KB1002)"},
					},
				},
			},
		},
		{
			name: "product name normalization (\" version \" → \" Version \") groups together",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-A", Title: "2019-02 Cumulative Update for Windows 10 version 1607 for x64-based Systems (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2019-02 Cumulative Update Preview for Windows 10 Version 1607 for x64-based Systems (KB1002)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-A",
							Title:        "2019-02 Cumulative Update for Windows 10 version 1607 for x64-based Systems (KB1001)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "B", UpdateID: "U-B"}},
						},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:   "U-B",
							Title:      "2019-02 Cumulative Update Preview for Windows 10 Version 1607 for x64-based Systems (KB1002)",
							Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "A", UpdateID: "U-A"}},
						},
					},
				},
			},
		},
		{
			name: "non-monthly title (e.g. .NET Framework) ignored",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-A", Title: "Security and Quality Rollup for .NET Framework 3.5.1 on Windows 7 SP1 (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2018-02 Preview of Monthly Quality Rollup for Windows 7 for x64-based Systems (KB1002)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-A", Title: "Security and Quality Rollup for .NET Framework 3.5.1 on Windows 7 SP1 (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2018-02 Preview of Monthly Quality Rollup for Windows 7 for x64-based Systems (KB1002)"},
					},
				},
			},
		},
		{
			name: "preexisting Supersedes/SupersededBy preserved (no duplicate added)",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID:       "B",
					Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "A"}},
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2018-02 Security Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB1002)"},
					},
				},
				{
					KBID:         "A",
					SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "B"}},
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-A", Title: "2018-02 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB1001)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID:         "A",
					SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "B"}},
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-A",
							Title:        "2018-02 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB1001)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "B", UpdateID: "U-B"}},
						},
					},
				},
				{
					KBID:       "B",
					Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "A"}},
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:   "U-B",
							Title:      "2018-02 Security Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB1002)",
							Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "A", UpdateID: "U-A"}},
						},
					},
				},
			},
		},
		{
			name: "empty UpdateID skipped (no malformed edges synthesized)",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "", Title: "2018-02 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2018-02 Security Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB1002)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "", Title: "2018-02 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2018-02 Security Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB1002)"},
					},
				},
			},
		},
		{
			name: "old Month, YYYY title: Preview ⊇ SecurityMonthly ⊇ SecurityOnly (Win 7 April 2017)",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "4015546",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-So", Title: "April, 2017 Security Only Quality Update for Windows 7 for x64-based Systems (KB4015546)"},
					},
				},
				{
					KBID: "4015549",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Sm", Title: "April, 2017 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015549)"},
					},
				},
				{
					KBID: "4015552",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Pv", Title: "April, 2017 Preview of Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015552)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "4015546",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-So",
							Title:        "April, 2017 Security Only Quality Update for Windows 7 for x64-based Systems (KB4015546)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "4015549", UpdateID: "U-Sm"}, {KBID: "4015552", UpdateID: "U-Pv"}},
						},
					},
				},
				{
					KBID: "4015549",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-Sm",
							Title:        "April, 2017 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015549)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "4015552", UpdateID: "U-Pv"}},
							Supersedes:   []microsoftkbSupersedesTypes.Supersedes{{KBID: "4015546", UpdateID: "U-So"}},
						},
					},
				},
				{
					KBID: "4015552",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:   "U-Pv",
							Title:      "April, 2017 Preview of Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015552)",
							Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "4015549", UpdateID: "U-Sm"}, {KBID: "4015546", UpdateID: "U-So"}},
						},
					},
				},
			},
		},
		{
			name: "invalid month digits (e.g. \"2025-13\"): skipped, no cross-track edges added",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-A", Title: "2025-13 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2025-13 Security Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB1002)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "A",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-A", Title: "2025-13 Security Only Quality Update for Windows Server 2008 R2 for x64-based Systems (KB1001)"},
					},
				},
				{
					KBID: "B",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-B", Title: "2025-13 Security Monthly Quality Rollup for Windows Server 2008 R2 for x64-based Systems (KB1002)"},
					},
				},
			},
		},
		{
			name: "old Month, YYYY with non-standard whitespace: skipped, no cross-track edges (regex is strict by design — see msuc.go)",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "4015546",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-So", Title: "April,  2017 Security Only Quality Update for Windows 7 for x64-based Systems (KB4015546)"},
					},
				},
				{
					KBID: "4015549",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Sm", Title: "April,   2017 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015549)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "4015546",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-So", Title: "April,  2017 Security Only Quality Update for Windows 7 for x64-based Systems (KB4015546)"},
					},
				},
				{
					KBID: "4015549",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Sm", Title: "April,   2017 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015549)"},
					},
				},
			},
		},
		{
			name: "old and modern titles share (year, month, product) group across formats",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "4015546",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-So", Title: "April, 2017 Security Only Quality Update for Windows 7 for x64-based Systems (KB4015546)"},
					},
				},
				{
					KBID: "4015549",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Sm", Title: "2017-04 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015549)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "4015546",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-So",
							Title:        "April, 2017 Security Only Quality Update for Windows 7 for x64-based Systems (KB4015546)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "4015549", UpdateID: "U-Sm"}},
						},
					},
				},
				{
					KBID: "4015549",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:   "U-Sm",
							Title:      "2017-04 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015549)",
							Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "4015546", UpdateID: "U-So"}},
						},
					},
				},
			},
		},
		{
			name: "SecurityMonthly ⊇ IECumulative — modern format (date in title)",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "4015549",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Sm", Title: "2017-04 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015549)"},
					},
				},
				{
					KBID: "4014661",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Ie", Title: "2017-04 Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based Systems (KB4014661)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "4015549",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:   "U-Sm",
							Title:      "2017-04 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015549)",
							Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "4014661", UpdateID: "U-Ie"}},
						},
					},
				},
				{
					KBID: "4014661",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-Ie",
							Title:        "2017-04 Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based Systems (KB4014661)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "4015549", UpdateID: "U-Sm"}},
						},
					},
				},
			},
		},
		{
			name: "SecurityMonthly ⊇ IECumulative — old format (date from ieCumOldReleaseMonth)",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "4012215",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Sm", Title: "March, 2017 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4012215)"},
					},
				},
				{
					KBID: "4012204",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Ie", Title: "Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based Systems (KB4012204)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "4012215",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:   "U-Sm",
							Title:      "March, 2017 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4012215)",
							Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "4012204", UpdateID: "U-Ie"}},
						},
					},
				},
				{
					KBID: "4012204",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-Ie",
							Title:        "Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based Systems (KB4012204)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "4012215", UpdateID: "U-Sm"}},
						},
					},
				},
			},
		},
		{
			name: "Preview ⊇ IECumulative — direct same-month edge",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "4015551",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Pv", Title: "2017-04 Preview of Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015551)"},
					},
				},
				{
					KBID: "4014661",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Ie", Title: "2017-04 Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based Systems (KB4014661)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "4015551",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:   "U-Pv",
							Title:      "2017-04 Preview of Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4015551)",
							Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "4014661", UpdateID: "U-Ie"}},
						},
					},
				},
				{
					KBID: "4014661",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-Ie",
							Title:        "2017-04 Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based Systems (KB4014661)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "4015551", UpdateID: "U-Pv"}},
						},
					},
				},
			},
		},
		{
			name: "SecurityOnly does NOT pair with IECumulative (no edge synthesised)",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "4015546",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-So", Title: "2017-04 Security Only Quality Update for Windows 7 for x64-based Systems (KB4015546)"},
					},
				},
				{
					KBID: "4014661",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Ie", Title: "2017-04 Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based Systems (KB4014661)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "4015546",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-So", Title: "2017-04 Security Only Quality Update for Windows 7 for x64-based Systems (KB4015546)"},
					},
				},
				{
					KBID: "4014661",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Ie", Title: "2017-04 Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based Systems (KB4014661)"},
					},
				},
			},
		},
		{
			name: "IE Cum old format with KBID not in ieCumOldReleaseMonth is silently skipped",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "4012215",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Sm", Title: "March, 2017 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4012215)"},
					},
				},
				{
					KBID: "9999999",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Ie", Title: "Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based Systems (KB9999999)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "4012215",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Sm", Title: "March, 2017 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB4012215)"},
					},
				},
				{
					KBID: "9999999",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Ie", Title: "Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based Systems (KB9999999)"},
					},
				},
			},
		},
		{
			name: "IE Cum 'lowercase systems' (modern format inconsistency) is normalized and pairs with MR",
			args: args{kbs: []microsoftkbTypes.KB{
				{
					KBID: "5011552",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Sm", Title: "2022-03 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB5011552)"},
					},
				},
				{
					KBID: "5011486",
					Updates: []microsoftkbUpdateTypes.Update{
						{UpdateID: "U-Ie", Title: "2022-03 Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based systems (KB5011486)"},
					},
				},
			}},
			want: []microsoftkbTypes.KB{
				{
					KBID: "5011552",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:   "U-Sm",
							Title:      "2022-03 Security Monthly Quality Rollup for Windows 7 for x64-based Systems (KB5011552)",
							Supersedes: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5011486", UpdateID: "U-Ie"}},
						},
					},
				},
				{
					KBID: "5011486",
					Updates: []microsoftkbUpdateTypes.Update{
						{
							UpdateID:     "U-Ie",
							Title:        "2022-03 Cumulative Security Update for Internet Explorer 11 for Windows 7 for x64-based systems (KB5011486)",
							SupersededBy: []microsoftkbSupersededByTypes.SupersededBy{{KBID: "5011552", UpdateID: "U-Sm"}},
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msuc.DeriveCrossTrackSupersedes(tt.args.kbs)
			if diff := cmp.Diff(tt.want, tt.args.kbs,
				cmpopts.SortSlices(func(x, y microsoftkbTypes.KB) bool { return microsoftkbTypes.Compare(x, y) < 0 }),
				cmpopts.SortSlices(func(x, y microsoftkbUpdateTypes.Update) bool { return microsoftkbUpdateTypes.Compare(x, y) < 0 }),
				cmpopts.SortSlices(func(x, y microsoftkbSupersededByTypes.SupersededBy) bool {
					return microsoftkbSupersededByTypes.Compare(x, y) < 0
				}),
				cmpopts.SortSlices(func(x, y microsoftkbSupersedesTypes.Supersedes) bool {
					return microsoftkbSupersedesTypes.Compare(x, y) < 0
				}),
			); diff != "" {
				t.Errorf("msuc.DeriveCrossTrackSupersedes() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestKBArticle(t *testing.T) {
	tests := []struct {
		name     string
		update   fetchTypes.Update
		want     string
		wantOK   bool
		hasError bool
	}{
		{
			name: "kb article field set",
			update: fetchTypes.Update{
				UpdateID:  "83c7b7e2-c04b-416c-94f1-4fe20696b7da",
				Title:     "Update Rollup for Lync Server 2013 Conferencing Server (KB2781551)",
				KBArticle: "2781551",
			},
			want:   "2781551",
			wantOK: true,
		},
		{
			name: "n/a hits the fallback map",
			update: fetchTypes.Update{
				UpdateID:  "0f570fdb-bf48-4bec-bc70-7f0df08f8f99",
				Title:     "Update Rollup for Microsoft Lync Server 2013 Conferencing Server (KB2781551)",
				KBArticle: "n/a",
			},
			want:   "2781551",
			wantOK: true,
		},
		{
			name: "n/a hits the skip map",
			update: fetchTypes.Update{
				UpdateID:  "b040ae3e-89dc-4c12-8df1-f33fa1d12903",
				Title:     "PowerShell LTS v7.6.10 (x64)",
				KBArticle: "n/a",
			},
			want:   "",
			wantOK: false,
		},
		{
			name: "kb number for an update in the fallback map errors",
			update: fetchTypes.Update{
				UpdateID:  "0f570fdb-bf48-4bec-bc70-7f0df08f8f99",
				Title:     "Update Rollup for Microsoft Lync Server 2013 Conferencing Server (KB2781551)",
				KBArticle: "2781551",
			},
			hasError: true,
		},
		{
			name: "kb number for an update in the skip map errors",
			update: fetchTypes.Update{
				UpdateID:  "b040ae3e-89dc-4c12-8df1-f33fa1d12903",
				Title:     "PowerShell LTS v7.6.10 (x64)",
				KBArticle: "5021051",
			},
			hasError: true,
		},
		{
			name: "n/a not in map errors",
			update: fetchTypes.Update{
				UpdateID:  "00000000-0000-0000-0000-000000000000",
				Title:     "Update Rollup for Microsoft Lync Server 2013 Conferencing Server (KB2781551)",
				KBArticle: "n/a",
			},
			hasError: true,
		},
		{
			name: "empty kb article errors",
			update: fetchTypes.Update{
				UpdateID: "00000000-0000-0000-0000-000000000000",
				Title:    "Update Rollup (KB1234567)",
			},
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok, err := msuc.KBArticle(tt.update)
			if (err != nil) != tt.hasError {
				t.Errorf("KBArticle() error = %v, wantErr %v", err, tt.hasError)
			}
			if got != tt.want {
				t.Errorf("KBArticle() = %v, want %v", got, tt.want)
			}
			if ok != tt.wantOK {
				t.Errorf("KBArticle() ok = %v, want %v", ok, tt.wantOK)
			}
		})
	}
}

// kbArticle checks kbArticleFallbacks before kbArticleSkips, so an update ID
// listed in both would have its kbArticleSkips entry silently ignored.
func TestKBArticleTablesDisjoint(t *testing.T) {
	for id := range msuc.KBArticleSkips {
		if kbid, ok := msuc.KBArticleFallbacks[id]; ok {
			t.Errorf("update ID %s is in both kbArticleSkips and kbArticleFallbacks (KB %s)", id, kbid)
		}
	}
}

func TestPackageSupersedes(t *testing.T) {
	tests := []struct {
		name  string
		kbid  string
		files []fetchTypes.DownloadFile
		want  []microsoftkbSupersedesTypes.Supersedes
	}{
		{
			// 2026-12 Cumulative Update for .NET Framework 3.5, 4.7.2 and 4.8
			// for Windows Server 2019 for x64.
			name: "cumulative update",
			kbid: "5139772",
			files: []fetchTypes.DownloadFile{
				{FileName: "windows10.0-kb5137289-x64-ndp48_5d3b4f017d57280abb45c0854871a2cf447a75b4.msu"},
				{FileName: "windows10.0-kb5137290-x64_b2bf6dc14335be77b22e703848812954a6cdca6c.msu"},
			},
			want: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5137289"}, {KBID: "5137290"}},
		},
		{
			// 2025-10 Security Only Update for .NET Framework 3.5.1, 4.6.2,
			// 4.7, 4.7.1, 4.7.2, 4.8 for Windows Server 2008 R2 for x64: the
			// packages for .NET Framework 4.x are installers named after their
			// version first.
			name: "installers",
			kbid: "5066748",
			files: []fetchTypes.DownloadFile{
				{FileName: "ndp47-kb5066726-x64_270873fddb96499be815cacd6432a44fe5ab9b09.exe"},
				{FileName: "ndp48-kb5066725-x64_2379de62eabcfd4f7a341e79f6cfbbaad77e387b.exe"},
				{FileName: "windows6.1-kb5066728-x64_a82211a81a05e06bb8970bd41c4e6679dd23972a.msu"},
			},
			want: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5066726"}, {KBID: "5066725"}, {KBID: "5066728"}},
		},
		{
			// A rollup whose only file carries its own KB number installs
			// nothing else.
			name:  "own KB only",
			kbid:  "5009467",
			files: []fetchTypes.DownloadFile{{FileName: "windows10.0-kb5009467-x64-ndp48_ab1964ebea987807639c024f82810bf9518ec752.msu"}},
		},
		{
			// A KB number is read whatever its case, and recorded once however
			// many files carry it. A file named after no KB number adds none.
			name: "case, repeats and names without a KB number",
			kbid: "5139772",
			files: []fetchTypes.DownloadFile{
				{FileName: "Windows10.0-KB5137289-x64-ndp48.msu"},
				{FileName: "windows10.0-kb5137289-x86-ndp48.msu"},
				{FileName: "ndp48-x86-x64-allos-enu.exe"},
			},
			want: []microsoftkbSupersedesTypes.Supersedes{{KBID: "5137289"}},
		},
		{
			name: "no files",
			kbid: "5139772",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if diff := cmp.Diff(tt.want, msuc.PackageSupersedes(tt.kbid, tt.files)); diff != "" {
				t.Errorf("PackageSupersedes() (-expected +got):\n%s", diff)
			}
		})
	}
}
