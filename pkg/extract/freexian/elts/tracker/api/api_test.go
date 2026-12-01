package api_test

import (
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/freexian/elts/tracker/api"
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
			name:     "unexpected status",
			args:     "./testdata/fixtures/unexpected-status",
			hasError: true,
		},
		{
			name:     "resolved without fixed version",
			args:     "./testdata/fixtures/resolved-without-fixed-version",
			hasError: true,
		},
		{
			name:     "unexpected nodsa reason",
			args:     "./testdata/fixtures/unexpected-nodsa-reason",
			hasError: true,
		},
		{
			name:     "unexpected nodsa reason at end of life",
			args:     "./testdata/fixtures/unexpected-nodsa-reason-end-of-life",
			hasError: true,
		},
		{
			name:     "unexpected urgency",
			args:     "./testdata/fixtures/unexpected-urgency",
			hasError: true,
		},
		{
			name:     "unexpected code name",
			args:     "./testdata/fixtures/unexpected-codename",
			hasError: true,
		},
		{
			name:     "ID not the file name",
			args:     "./testdata/fixtures/id-mismatch",
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			err := api.Extract(tt.args, api.WithDir(dir))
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
