// Command print-enums prints every enum value of the extracted-data schema
// known to this build, one per line as
// "<module-relative package path>.<type>\t<value>"
// (e.g. "pkg/extract/types/data/severity.SeverityType\tvendor").
//
// Consumers (vuls2, vuls0) run this command twice — once without a version so
// it resolves through their own go.mod, and once at vuls-data-update HEAD
// (e.g. @main / @nightly) — and diff the outputs in CI to detect enum
// additions that require a dependency bump:
//
//	diff \
//	  <(go run github.com/MaineK00n/vuls-data-update/tools/print-enums) \
//	  <(go run github.com/MaineK00n/vuls-data-update/tools/print-enums@main)
//
// Values are printed in declaration (vocabulary) order, which is also the
// sort order of the data the build writes. Values are never removed or
// renamed, so the diff should only ever show added lines: a removed line
// signals a reorder, removal or rename to look into. Where a value is declared
// does not matter to consumers (by convention it is slotted into its vendor
// block, see cpecriterion/range RangeTypes), so an added line may land
// mid-list. The consumer only needs to know that a value was added, which a
// plain diff reports either way.
package main

import (
	stderrors "errors"
	"fmt"
	"os"

	"github.com/pkg/errors"

	criteriaTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria"
	criterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion"
	cpecriterionTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion"
	cpecriterionrangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range"
	necTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/noneexistcriterion"
	affectedTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected"
	affectedrangeTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range"
	vcPackageTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package"
	warningTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/condition/criteria/warning"
	severityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run() error {
	return stderrors.Join(
		printEnum("pkg/extract/types/data/detection/condition/criteria", "CriteriaOperatorType", criteriaTypes.CriteriaOperatorTypes()),
		printEnum("pkg/extract/types/data/detection/condition/criteria/criterion", "CriterionType", criterionTypes.CriterionTypes()),
		printEnum("pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion", "PackedEncoding", cpecriterionTypes.PackedEncodings()),
		printEnum("pkg/extract/types/data/detection/condition/criteria/criterion/cpecriterion/range", "RangeType", cpecriterionrangeTypes.RangeTypes()),
		printEnum("pkg/extract/types/data/detection/condition/criteria/criterion/noneexistcriterion", "PackageType", necTypes.PackageTypes()),
		printEnum("pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected", "UnconvertedReason", affectedTypes.UnconvertedReasons()),
		printEnum("pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/affected/range", "RangeType", affectedrangeTypes.RangeTypes()),
		printEnum("pkg/extract/types/data/detection/condition/criteria/criterion/versioncriterion/package", "PackageType", vcPackageTypes.PackageTypes()),
		printEnum("pkg/extract/types/data/detection/condition/criteria/warning", "Kind", warningTypes.Kinds()),
		printEnum("pkg/extract/types/data/severity", "SeverityType", severityTypes.SeverityTypes()),
	)
}

func printEnum[T ~string](pkg, name string, values []T) error {
	for _, v := range values {
		if _, err := fmt.Printf("%s.%s\t%s\n", pkg, name, v); err != nil {
			return errors.Wrapf(err, "print %s.%s", pkg, name)
		}
	}
	return nil
}
