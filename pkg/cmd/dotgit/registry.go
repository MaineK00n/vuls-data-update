package dotgit

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/MakeNowJust/heredoc"
	"github.com/pkg/errors"
	"github.com/spf13/cobra"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/cp"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/delete"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/ls"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/push"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/status"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/tag"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/untag"
	utilGitHub "github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/util/github"
)

func newCmdRegistry() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "registry",
		Short: "Operations for registry dotgits",
		Example: heredoc.Doc(`
			$ vuls-data-update dotgit registry ls
			$ vuls-data-update dotgit registry status ghcr.io/vulsio/vuls-data-db:vuls-data-raw-debian-security-tracker-api
			$ vuls-data-update dotgit registry push ghcr.io/vulsio/vuls-data-db:vuls-data-raw-debian-security-tracker-api vuls-data-raw-debian-security-tracker-api.tar.zst
			$ vuls-data-update dotgit registry delete ghcr.io/vulsio/vuls-data-db@sha256:5b71484ba9f1565f7ed5cd3aa34b027c44e1773a6e418328ea38a05f9b459f23
			$ vuls-data-update dotgit registry cp ghcr.io/vuls-data-db-backup:vuls-data-raw-debian-security-tracker-api-backup-daily ghcr.io/vulsio/vuls-data-db:vuls-data-raw-debian-security-tracker-api
			$ vuls-data-update dotgit registry tag ghcr.io/vulsio/vuls-data-db:vuls-data-raw-debian-security-tracker-api vuls-data-raw-test
			$ vuls-data-update dotgit registry untag ghcr.io/vulsio/vuls-data-db:vuls-data-raw-test
		`),
	}

	cmd.AddCommand(
		newCmdRegistryLs(), newCmdRegistryStatus(),
		newCmdRegistryPush(), newCmdRegistryDelete(), newCmdRegistryCp(), newCmdRegistryTag(), newCmdRegistryUntag(),
	)

	return cmd
}

// checkTokenScopes checks that the token has the scopes required to operate on the given images.
// Images in a registry other than ghcr.io are ignored since the scopes are GitHub specific.
func checkTokenScopes(token string, images []string, required ...string) error {
	if !slices.ContainsFunc(images, func(image string) bool {
		registry, _, _ := strings.Cut(image, "/")
		return registry == "ghcr.io"
	}) {
		return nil
	}

	return utilGitHub.CheckScopes(token, required)
}

func newCmdRegistryLs() *cobra.Command {
	options := &struct {
		repositories []string
		token        string

		taggedOnly bool
	}{
		repositories: []string{"ghcr.io/vulsio/vuls-data-db", "ghcr.io/vulsio/vuls-data-db-archive", "ghcr.io/vulsio/vuls-data-db-backup"},
		token:        os.Getenv("GITHUB_TOKEN"),

		taggedOnly: false,
	}

	cmd := &cobra.Command{
		Use:   "ls",
		Short: "List registry dotgit images",
		Example: heredoc.Doc(`
			$ vuls-data-update dotgit registry ls
		`),
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if err := checkTokenScopes(options.token, options.repositories, utilGitHub.ScopeReadPackages); err != nil {
				return errors.Wrap(err, "failed to check GitHub token scopes")
			}

			rs := make([]ls.Repository, 0, len(options.repositories))
			for _, r := range options.repositories {
				repo, err := remote.NewRepository(r)
				if err != nil {
					return errors.Wrapf(err, "create client for %s", r)
				}
				if repo.Reference.Reference != "" {
					return errors.Errorf("unexpected repository format. expected: %q, actual: %q", []string{"<repository>"}, r)
				}

				owner, pack, err := func() (string, string, error) {
					switch repo.Reference.Registry {
					case "ghcr.io":
						lhs, rhs, ok := strings.Cut(repo.Reference.Repository, "/")
						if !ok {
							return "", "", errors.Errorf("unexpected repository format. expected: %q, actual: %q", "<registry>/<owner>/<package>", r)
						}
						return lhs, rhs, nil
					default:
						return "", "", nil
					}
				}()
				if err != nil {
					return errors.Wrap(err, "parse repository")
				}

				rs = append(rs, ls.Repository{Registry: repo.Reference.Registry, Owner: owner, Package: pack})
			}

			ps, err := ls.List(rs, options.token, ls.WithTaggedOnly(options.taggedOnly))
			if err != nil {
				return errors.Wrap(err, "failed to list registry dotgits")
			}
			if err := json.MarshalWrite(os.Stdout, ps, jsontext.WithIndent("  "), json.Deterministic(true)); err != nil {
				return errors.Wrap(err, "failed to print registry dotgits")
			}
			return nil
		},
	}

	cmd.Flags().StringSliceVarP(&options.repositories, "repositories", "", options.repositories, "specify repositories. format: <registry>/<owner>/<package>")
	cmd.Flags().StringVarP(&options.token, "token", "", options.token, "specify GitHub token")
	cmd.Flags().BoolVarP(&options.taggedOnly, "tagged-only", "", options.taggedOnly, "show only tagged images")

	return cmd
}

func newCmdRegistryStatus() *cobra.Command {
	options := &struct {
		retry     int
		retryWait time.Duration
	}{
		retry:     4,
		retryWait: 5 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "status <image>",
		Short: "Show registry dotgit image status",
		Example: heredoc.Doc(`
			$ vuls-data-update dotgit registry status ghcr.io/vulsio/vuls-data-db:vuls-data-raw-debian-security-tracker-api
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			s, err := status.Status(args[0], status.WithRetry(options.retry), status.WithRetryWait(options.retryWait))
			if err != nil {
				return errors.Wrap(err, "failed to get registry dotgit status")
			}
			if err := json.MarshalWrite(os.Stdout, s, json.Deterministic(true)); err != nil {
				return errors.Wrap(err, "failed to print registry dotgit status")
			}
			return nil
		},
	}

	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retries of a request to the registry")
	cmd.Flags().DurationVarP(&options.retryWait, "retry-wait", "", options.retryWait, "wait before the first retry, doubled for each one after")

	return cmd
}

func newCmdRegistryPush() *cobra.Command {
	options := &struct {
		force     bool
		token     string
		retry     int
		retryWait time.Duration
	}{
		force:     false,
		token:     os.Getenv("GITHUB_TOKEN"),
		retry:     4,
		retryWait: 5 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "push <image> <dotgit path>",
		Short: "Push local dotgit image to registry",
		Example: heredoc.Doc(`
			$ vuls-data-update dotgit registry push ghcr.io/vulsio/vuls-data-db:vuls-data-raw-debian-security-tracker-api vuls-data-raw-debian-security-tracker-api.tar.zst
		`),
		Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := checkTokenScopes(options.token, []string{args[0]}, utilGitHub.ScopeWritePackages); err != nil {
				return errors.Wrap(err, "failed to check GitHub token scopes")
			}

			if err := push.Push(args[0], args[1], options.token, push.WithForce(options.force), push.WithRetry(options.retry), push.WithRetryWait(options.retryWait)); err != nil {
				return errors.Wrap(err, "failed to push dotgit image")
			}
			return nil
		},
	}

	cmd.Flags().BoolVarP(&options.force, "force", "f", options.force, "overwrite existing tag")
	cmd.Flags().StringVarP(&options.token, "token", "", options.token, "specify GitHub token")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retries of a request to the registry")
	cmd.Flags().DurationVarP(&options.retryWait, "retry-wait", "", options.retryWait, "wait before the first retry, doubled for each one after")

	return cmd
}

func newCmdRegistryDelete() *cobra.Command {
	options := &struct {
		force bool
		token string
	}{
		force: false,
		token: os.Getenv("GITHUB_TOKEN"),
	}

	cmd := &cobra.Command{
		Use:   "delete <image>...",
		Short: "Delete registry dotgit images",
		Long: heredoc.Doc(`
			Delete registry dotgit images.

			The versions of a package are listed once for all the images given, so delete many images in one call rather than one call per image.
			An image that fails to be deleted does not stop the others, and the command fails at the end if any did.
			A GitHub rate limit that persists through the retries stops the command at once, leaving the images not yet deleted for a later run.
			The DELETEs go out at least a second apart, as GitHub asks of a client that makes many of them.
		`),
		Example: heredoc.Doc(`
			$ vuls-data-update dotgit registry delete ghcr.io/vulsio/vuls-data-db@sha256:5b71484ba9f1565f7ed5cd3aa34b027c44e1773a6e418328ea38a05f9b459f23
			$ vuls-data-update dotgit registry delete ghcr.io/vulsio/vuls-data-db@sha256:5b71484ba9f1565f7ed5cd3aa34b027c44e1773a6e418328ea38a05f9b459f23 ghcr.io/vulsio/vuls-data-db@sha256:6cb985595c5e29861b266ae89ac42946dc5451557b8fd949ad08df12f9615efb
		`),
		Args: cobra.MinimumNArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := checkTokenScopes(options.token, args, utilGitHub.ScopeReadPackages, utilGitHub.ScopeDeletePackages); err != nil {
				return errors.Wrap(err, "failed to check GitHub token scopes")
			}

			if err := delete.Delete(args, options.token, delete.WithForce(options.force)); err != nil {
				return errors.Wrap(err, "failed to delete registry dotgit image")
			}
			return nil
		},
	}

	cmd.Flags().BoolVarP(&options.force, "force", "f", options.force, "delete even if the version is tagged")
	cmd.Flags().StringVarP(&options.token, "token", "", options.token, "specify GitHub token")

	return cmd
}

func newCmdRegistryCp() *cobra.Command {
	options := &struct {
		force     bool
		token     string
		retry     int
		retryWait time.Duration
	}{
		force:     false,
		token:     os.Getenv("GITHUB_TOKEN"),
		retry:     4,
		retryWait: 5 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "cp <from image(<repository>@<digest>, <repository>:<tag>, <repository>:<tag>@<digest>)> <to image(<repository>:<tag>)>",
		Short: "Copy registry dotgit images",
		Example: heredoc.Doc(`
			$ vuls-data-update dotgit registry cp ghcr.io/vuls-data-db-backup:vuls-data-raw-debian-security-tracker-api-backup-daily ghcr.io/vulsio/vuls-data-db:vuls-data-raw-debian-security-tracker-api
		`),
		Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := checkTokenScopes(options.token, []string{args[1]}, utilGitHub.ScopeWritePackages); err != nil {
				return errors.Wrap(err, "failed to check GitHub token scopes")
			}

			if err := cp.Copy(args[0], args[1], options.token, cp.WithForce(options.force), cp.WithRetry(options.retry), cp.WithRetryWait(options.retryWait)); err != nil {
				return errors.Wrap(err, "failed to copy registry dotgit image")
			}
			return nil
		},
	}

	cmd.Flags().BoolVarP(&options.force, "force", "f", options.force, "overwrite existing image")
	cmd.Flags().StringVarP(&options.token, "token", "", options.token, "specify GitHub token")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retries of a request to the registry")
	cmd.Flags().DurationVarP(&options.retryWait, "retry-wait", "", options.retryWait, "wait before the first retry, doubled for each one after")

	return cmd
}

func newCmdRegistryTag() *cobra.Command {
	options := &struct {
		token     string
		retry     int
		retryWait time.Duration
	}{
		token:     os.Getenv("GITHUB_TOKEN"),
		retry:     4,
		retryWait: 5 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "tag <image> <new-tag>",
		Short: "Add new tag to registry dotgit images",
		Example: heredoc.Doc(`
			$ vuls-data-update dotgit registry tag ghcr.io/vulsio/vuls-data-db:vuls-data-raw-debian-security-tracker-api vuls-data-raw-test
			$ vuls-data-update dotgit registry tag ghcr.io/vulsio/vuls-data-db@sha256:5b71484ba9f1565f7ed5cd3aa34b027c44e1773a6e418328ea38a05f9b459f23 vuls-raw-test
		`),
		Args: cobra.ExactArgs(2),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := checkTokenScopes(options.token, []string{args[0]}, utilGitHub.ScopeWritePackages); err != nil {
				return errors.Wrap(err, "failed to check GitHub token scopes")
			}

			if err := tag.Tag(args[0], args[1], options.token, tag.WithRetry(options.retry), tag.WithRetryWait(options.retryWait)); err != nil {
				return errors.Wrap(err, "failed to add tag")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.token, "token", "", options.token, "specify GitHub token")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retries of a request to the registry")
	cmd.Flags().DurationVarP(&options.retryWait, "retry-wait", "", options.retryWait, "wait before the first retry, doubled for each one after")

	return cmd
}

func newCmdRegistryUntag() *cobra.Command {
	options := &struct {
		token     string
		retry     int
		retryWait time.Duration
	}{
		token:     os.Getenv("GITHUB_TOKEN"),
		retry:     4,
		retryWait: 5 * time.Second,
	}

	cmd := &cobra.Command{
		Use:   "untag <image>",
		Short: "Remove tag from registry dotgit images",
		Example: heredoc.Doc(`
			$ vuls-data-update dotgit registry untag ghcr.io/vulsio/vuls-data-db:vuls-data-raw-test
		`),
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if err := checkTokenScopes(options.token, []string{args[0]}, utilGitHub.ScopeWritePackages, utilGitHub.ScopeDeletePackages); err != nil {
				return errors.Wrap(err, "failed to check GitHub token scopes")
			}

			if err := untag.Untag(args[0], options.token, untag.WithRetry(options.retry), untag.WithRetryWait(options.retryWait)); err != nil {
				return errors.Wrap(err, "failed to remove tag")
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&options.token, "token", "", options.token, "specify GitHub token")
	cmd.Flags().IntVarP(&options.retry, "retry", "", options.retry, "number of retries of a request to the registry")
	cmd.Flags().DurationVarP(&options.retryWait, "retry-wait", "", options.retryWait, "wait before the first retry, doubled for each one after")

	return cmd
}
