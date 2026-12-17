package vince_test

import (
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/certcc/vince"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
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
			args:   "./testdata/fixtures/happy",
			golden: "./testdata/golden/happy",
		},
		{
			name:     "unexpected vuid",
			args:     "./testdata/fixtures/unexpected-vuid",
			hasError: true,
		},
		{
			name:     "unexpected idnumber",
			args:     "./testdata/fixtures/unexpected-idnumber",
			hasError: true,
		},
		{
			name:     "unexpected CVE ID",
			args:     "./testdata/fixtures/unexpected-cve-id",
			hasError: true,
		},
		{
			// As the case above, with the CVE ID in a vul rather than in
			// cveids.
			name:     "unexpected CVE ID of a vulnerability",
			args:     "./testdata/fixtures/unexpected-vul-cve-id",
			hasError: true,
		},
		{
			name:     "stale CVE ID fix",
			args:     "./testdata/fixtures/stale-fix",
			hasError: true,
		},
		{
			name:     "duplicate vulnerability described differently",
			args:     "./testdata/fixtures/duplicate-vulnerability",
			hasError: true,
		},
		{
			name:     "vendor status for no vulnerability of the note",
			args:     "./testdata/fixtures/unknown-vendor-vul",
			hasError: true,
		},
		{
			name:     "unexpected uid of a vulnerability without a CVE ID",
			args:     "./testdata/fixtures/unexpected-uid",
			hasError: true,
		},
		{
			name:     "unexpected uid of a vulnerability with a CVE ID",
			args:     "./testdata/fixtures/unexpected-cve-uid",
			hasError: true,
		},
		{
			name:     "unexpected date",
			args:     "./testdata/fixtures/unexpected-date",
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()

			fixturePath, err := utiltest.QueryUnescapeFileTree(t.TempDir(), tt.args)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}

			err = vince.Extract(fixturePath, vince.WithDir(dir))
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
