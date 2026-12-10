package oval_test

import (
	"encoding/xml"
	"path/filepath"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/internal/oval"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestWrite(t *testing.T) {
	tests := []struct {
		name     string
		doc      string
		shared   string // the name WriteShared is given; Write is called when it is empty
		golden   string
		hasError bool
	}{
		{
			name:   "every kind",
			doc:    every,
			golden: filepath.Join("testdata", "golden", "every"),
		},
		{
			name:   "shared tree",
			doc:    `<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5" xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"><generator><oval:product_name>Example OVAL Generator</oval:product_name><oval:schema_version>5.11.2</oval:schema_version><oval:timestamp>2025-01-02T03:04:05</oval:timestamp></generator><definitions><definition id="oval:com.example:def:1" version="1" class="patch"><criteria><criterion test_ref="oval:com.example:tst:1"/></criteria></definition></definitions><tests><linux-def:rpminfo_test id="oval:com.example:tst:1" version="1" check="at least one"><linux-def:object object_ref="oval:com.example:obj:1"/></linux-def:rpminfo_test></tests></oval_definitions>`,
			shared: "com.example.exsa-2025-0001",
			golden: filepath.Join("testdata", "golden", "shared"),
		},
		{
			name:   "generator only",
			doc:    `<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:oval="http://oval.mitre.org/XMLSchema/oval-common-5"><generator><oval:product_name>Example OVAL Generator</oval:product_name><oval:schema_version>5.11.2</oval:schema_version><oval:timestamp>2025-01-02T03:04:05</oval:timestamp></generator></oval_definitions>`,
			golden: filepath.Join("testdata", "golden", "generator-only"),
		},
		{
			name:     "id out of the tree",
			doc:      `<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"><tests><linux-def:rpminfo_test id="../../../outside" version="1" check="at least one"/></tests></oval_definitions>`,
			hasError: true,
		},
		{
			// It stays in the tree, but would write over a definition.
			name:     "id out of its kind",
			doc:      `<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"><tests><linux-def:rpminfo_test id="../../definitions/oval:x:def:1" version="1" check="at least one"/></tests></oval_definitions>`,
			hasError: true,
		},
		{
			name:     "empty id",
			doc:      `<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:linux-def="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"><tests><linux-def:rpminfo_test version="1" check="at least one"/></tests></oval_definitions>`,
			hasError: true,
		},
		{
			name:     "empty definition id",
			doc:      `<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"><definitions><definition version="1" class="patch"/></definitions></oval_definitions>`,
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var doc document
			if err := xml.Unmarshal([]byte(tt.doc), &doc); err != nil {
				t.Fatal("unexpected error:", err)
			}

			dir := t.TempDir()
			var err error
			switch tt.shared {
			case "":
				err = oval.Write(dir, doc)
			default:
				err = oval.WriteShared(dir, tt.shared, doc)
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
