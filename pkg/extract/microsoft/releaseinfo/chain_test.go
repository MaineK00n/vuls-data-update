package releaseinfo

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
)

// The pages give every pair of updates sharing a revision a later date to the
// higher KB number, so the fixtures cannot tell the date deciding from the
// number falling back behind it. These pairs run the number against the date.
func TestChain(t *testing.T) {
	tests := []struct {
		name string
		us   []update
		want map[string][]string
	}{
		{
			name: "the later date supersedes at a shared revision, whatever the KB numbers say",
			us: []update{
				{
					kbID:     "5000001",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 100,
					date:     time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000002",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 100,
					date:     time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
			},
			want: map[string][]string{"5000001": {"5000002"}},
		},
		{
			name: "the KB number decides only where the date ties as well",
			us: []update{
				{
					kbID:     "5000002",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 100,
					date:     time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000001",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 100,
					date:     time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
			},
			want: map[string][]string{"5000002": {"5000001"}},
		},
		{
			name: "a KB listed again at the next build does not supersede itself",
			us: []update{
				{
					kbID:     "5000003",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 102,
					date:     time.Date(2026, time.January, 15, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000001",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 101,
					date:     time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000001",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 100,
					date:     time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
			},
			want: map[string][]string{"5000003": {"5000001"}},
		},
		{
			name: "an out-of-band hotpatch takes its month's monthly edge and is superseded by nothing, and a baseline restarts the line",
			us: []update{
				{
					kbID:     "5000001",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 100,
					date:     time.Date(2026, time.January, 13, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: true,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000002",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 200,
					date:     time.Date(2026, time.February, 10, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000003",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 300,
					date:     time.Date(2026, time.March, 10, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000004",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 310,
					date:     time.Date(2026, time.March, 13, 0, 0, 0, 0, time.UTC),
					letter:   "OOB",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000005",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 400,
					date:     time.Date(2026, time.April, 14, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: true,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000006",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 500,
					date:     time.Date(2026, time.May, 12, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
			},
			want: map[string][]string{"5000003": {"5000002"}, "5000004": {"5000002"}},
		},
		{
			name: "an out-of-band hotpatch in its baseline's month supersedes nothing, nor is chained into",
			us: []update{
				{
					kbID:     "5000001",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 100,
					date:     time.Date(2026, time.January, 13, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: true,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000002",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 110,
					date:     time.Date(2026, time.January, 17, 0, 0, 0, 0, time.UTC),
					letter:   "OOB",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000003",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 200,
					date:     time.Date(2026, time.February, 10, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
			},
			want: map[string][]string{},
		},
		{
			name: "two monthly hotpatches of one month are both superseded and neither supersedes the other",
			us: []update{
				{
					kbID:     "5000001",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 100,
					date:     time.Date(2026, time.January, 13, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: true,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000002",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 200,
					date:     time.Date(2026, time.February, 10, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000003",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 300,
					date:     time.Date(2026, time.March, 10, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000004",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 305,
					date:     time.Date(2026, time.March, 12, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000005",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 310,
					date:     time.Date(2026, time.March, 13, 0, 0, 0, 0, time.UTC),
					letter:   "OOB",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "5000006",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 400,
					date:     time.Date(2026, time.April, 14, 0, 0, 0, 0, time.UTC),
					letter:   "B",
					hotpatch: true,
					baseline: false,
					raw:      "windows-11.json",
				},
			},
			want: map[string][]string{"5000003": {"5000002"}, "5000004": {"5000002"}, "5000005": {"5000002"}, "5000006": {"5000004", "5000003"}},
		},
		{
			// KB4073290 is for x64-based systems and KB4073291 for x86-based ones.
			name: "updates shipped side by side for different architectures share their place",
			us: []update{
				{
					kbID:     "4051963",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 100,
					date:     time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
					letter:   "D",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "4073290",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 101,
					date:     time.Date(2026, time.January, 17, 0, 0, 0, 0, time.UTC),
					letter:   "OOB",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "4073291",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 102,
					date:     time.Date(2026, time.January, 18, 0, 0, 0, 0, time.UTC),
					letter:   "OOB",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
				{
					kbID:     "4058258",
					url:      "",
					page:     "windows-11",
					release:  "Windows 11 Version 24H2",
					major:    26100,
					revision: 103,
					date:     time.Date(2026, time.January, 31, 0, 0, 0, 0, time.UTC),
					letter:   "D",
					hotpatch: false,
					baseline: false,
					raw:      "windows-11.json",
				},
			},
			want: map[string][]string{"4073290": {"4051963"}, "4073291": {"4051963"}, "4058258": {"4073290", "4073291"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kbs, err := chain(tt.us)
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

// A KB on two pages takes its link from whichever page has one.
func TestChainURL(t *testing.T) {
	kbs, err := chain([]update{
		{
			kbID:     "5000001",
			url:      "",
			page:     "windows-11",
			release:  "Windows 11 Version 24H2",
			major:    26100,
			revision: 100,
			date:     time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
			letter:   "B",
			hotpatch: false,
			baseline: false,
			raw:      "windows-11.json",
		},
		{
			kbID:     "5000001",
			url:      "https://support.microsoft.com/help/5000001",
			page:     "windows-server",
			release:  "Windows Server 2025",
			major:    26100,
			revision: 100,
			date:     time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC),
			letter:   "B",
			hotpatch: false,
			baseline: false,
			raw:      "windows-server.json",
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
	if _, err := chain([]update{
		{
			kbID:     "4073290",
			url:      "",
			page:     "windows-11",
			release:  "Windows 11 Version 24H2",
			major:    26100,
			revision: 101,
			date:     time.Date(2018, time.January, 17, 0, 0, 0, 0, time.UTC),
			letter:   "OOB",
			hotpatch: false,
			baseline: false,
			raw:      "windows-11.json",
		},
		{
			kbID:     "5000001",
			url:      "",
			page:     "windows-11",
			release:  "Windows 11 Version 24H2",
			major:    26100,
			revision: 102,
			date:     time.Date(2018, time.January, 17, 0, 0, 0, 0, time.UTC),
			letter:   "OOB",
			hotpatch: false,
			baseline: false,
			raw:      "windows-11.json",
		},
		{
			kbID:     "4073291",
			url:      "",
			page:     "windows-11",
			release:  "Windows 11 Version 24H2",
			major:    26100,
			revision: 103,
			date:     time.Date(2018, time.January, 18, 0, 0, 0, 0, time.UTC),
			letter:   "OOB",
			hotpatch: false,
			baseline: false,
			raw:      "windows-11.json",
		},
	}); err == nil {
		t.Error("chain(). expected error has not occurred")
	}
}
