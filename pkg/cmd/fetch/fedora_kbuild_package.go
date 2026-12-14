package fetch

import (
	"path/filepath"

	kbuildpackage "github.com/MaineK00n/vuls-data-update/pkg/fetch/fedora/kbuild-package"
	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"
)

func newCmdFedoraKbuildPackage() *cobra.Command {
	dir := filepath.Join(util.CacheDir(), "fetch", "fedora", "kbuild-package")
	var offline bool
	cmd := &cobra.Command{
		Use:   "fedora-kbuild-package [MANIFEST]",
		Short: "Archive Fedora kernel RPMs and generate Kbuild and module evidence",
		Args: func(cmd *cobra.Command, args []string) error {
			if offline {
				return cobra.NoArgs(cmd, args)
			}
			return cobra.ExactArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			if offline {
				return errors.Wrap(kbuildpackage.Rebuild(cmd.Context(), dir), "failed to rebuild Fedora kernel package Kbuild")
			}
			return errors.Wrap(kbuildpackage.Fetch(cmd.Context(), args[0], dir), "failed to archive Fedora kernel package Kbuild")
		},
	}
	cmd.Flags().StringVarP(&dir, "dir", "d", dir, "output directory for a single Fedora kernel build")
	cmd.Flags().BoolVar(&offline, "offline", false, "regenerate a missing raw directory from archived RPMs")
	return cmd
}
