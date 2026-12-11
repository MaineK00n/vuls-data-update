package json_test

import (
	"path/filepath"
	"testing"

	"github.com/knqyf263/go-cpe/naming"

	paloaltoJSON "github.com/MaineK00n/vuls-data-update/pkg/extract/paloalto/json"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
)

func TestExtract(t *testing.T) {
	tests := []struct {
		name     string
		args     string
		hasError bool
	}{
		{
			name: "happy",
			args: "./testdata/fixtures",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			err := paloaltoJSON.Extract(tt.args, paloaltoJSON.WithDir(dir))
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

// The CPE of an unconverted criterion is never matched, but it is still a CPE
// that the data carries, so it has to bind like any other.
func TestVendorCPEBinds(t *testing.T) {
	if _, err := naming.UnbindFS(string(paloaltoJSON.VendorCPE)); err != nil {
		t.Errorf("unbind %q: %v", paloaltoJSON.VendorCPE, err)
	}
}
