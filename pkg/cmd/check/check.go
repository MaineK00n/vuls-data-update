package check

import (
	"os"

	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"

	"github.com/MaineK00n/vuls-data-update/pkg/check/unconverted"
)

func NewCmdCheck() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "check <subcommand>",
		Short: "Check extracted data",
		Example: heredoc.Doc(`
			$ vuls-data-update check unconverted vuls-data-extracted-microsoft-cvrf
		`),
	}

	cmd.AddCommand(newCmdUnconverted())

	return cmd
}

func newCmdUnconverted() *cobra.Command {
	options := &struct {
		limit int
	}{
		limit: 100,
	}

	cmd := &cobra.Command{
		Use:   "unconverted <extracted repository>",
		Short: "Report the unconverted criteria of an extracted repository, and fail on those the extractor has to be fixed for",
		Long: heredoc.Doc(`
			Report the unconverted criteria of an extracted repository in Markdown:
			their number by reason, and the criteria the extractor has to be fixed
			for. Those are the criteria whose reason says the extractor met what it
			does not know, the unconverted criteria without a reason, those with a
			reason this build does not know, and the criteria with a reason that
			are not unconverted.

			The command fails when there is any, after writing the report to
			stdout, and when it cannot read the repository, before writing
			anything. Its error says which.
		`),
		Example: heredoc.Doc(`
			$ vuls-data-update check unconverted vuls-data-extracted-microsoft-cvrf
			$ vuls-data-update check unconverted --limit 0 vuls-data-extracted-microsoft-cvrf
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			r, err := unconverted.Scan(args[0], options.limit)
			if err != nil {
				return errors.Wrap(err, "failed to check unconverted criteria")
			}
			if err := r.WriteMarkdown(os.Stdout); err != nil {
				return errors.Wrap(err, "failed to check unconverted criteria")
			}
			if err := r.Err(); err != nil {
				return errors.Wrap(err, "failed to check unconverted criteria")
			}
			return nil
		},
	}

	cmd.Flags().IntVarP(&options.limit, "limit", "", options.limit, "maximum number of criteria to fix to list (0: all)")

	return cmd
}
