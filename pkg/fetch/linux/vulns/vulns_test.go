package vulns_test

import (
	"path/filepath"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/linux/vulns"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test/git"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		testdata string
		golden   string
		hasError bool
	}{
		{
			name:     "happy path",
			testdata: "testdata/fixtures/happy",
			golden:   filepath.Join("testdata", "golden", "happy"),
		},
		{
			name:     "dyad line without four fields",
			testdata: "testdata/fixtures/broken-dyad",
			hasError: true,
		},
		{
			name:     "file name and record disagree on the CVE ID",
			testdata: "testdata/fixtures/mismatched-id",
			hasError: true,
		},
		{
			name:     "record spells the CVE ID both ways, with different IDs",
			testdata: "testdata/fixtures/conflicting-id",
			hasError: true,
		},
		{
			name:     "no rejected CVE",
			testdata: "testdata/fixtures/no-rejected",
			hasError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := git.Populate(t.TempDir(), tt.testdata)
			if err != nil {
				t.Fatalf("git init. err: %v", err)
			}

			dir := t.TempDir()
			err = vulns.Fetch(vulns.WithRepoURL(d), vulns.WithDir(dir))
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
