package detail_test

import (
	"strings"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/extract/jvn/feed/detail"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
)

func TestExtract(t *testing.T) {
	tests := []struct {
		name     string
		args     string
		lang     string
		golden   string
		wantErr  string
		hasError bool
	}{
		{
			name:   "happy",
			args:   "./testdata/fixtures/happy",
			golden: "./testdata/golden/happy",
		},
		{
			name:   "en",
			args:   "./testdata/fixtures/en",
			lang:   "en",
			golden: "./testdata/golden/en",
		},
		{
			name:     "unknown-lang",
			args:     "./testdata/fixtures/happy",
			lang:     "fr",
			wantErr:  `unexpected lang. expected: ["ja" "en"], actual: "fr"`,
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			opts := []detail.Option{detail.WithDir(dir)}
			if tt.lang != "" {
				opts = append(opts, detail.WithLang(tt.lang))
			}
			err := detail.Extract(tt.args, opts...)
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Errorf("Extract() error = %v, want it to contain %q", err, tt.wantErr)
			}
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
