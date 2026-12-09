package cp

import (
	"context"
	"log/slog"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/retry"
)

type options struct {
	force bool
}

type Option interface {
	apply(*options)
}

type forceOption bool

func (f forceOption) apply(opts *options) {
	opts.force = bool(f)
}

func WithForce(force bool) Option {
	return forceOption(force)
}

func Copy(from, to, token string, opts ...Option) error {
	options := &options{
		force: false,
	}

	for _, opt := range opts {
		opt.apply(options)
	}

	ctx := context.TODO()

	fr, err := remote.NewRepository(from)
	if err != nil {
		return errors.Wrapf(err, "create client for %s", from)
	}
	if fr.Reference.Reference == "" {
		return errors.Errorf("unexpected repository format. expected: %q, actual: %q", []string{"<repository>@<digest>", "<repository>:<tag>", "<repository>:<tag>@<digest>"}, from)
	}

	tr, err := remote.NewRepository(to)
	if err != nil {
		return errors.Wrapf(err, "create client for %s", to)
	}
	// Copy resolves the source, so a digest names it perfectly well, but the
	// destination reference is what the manifest is PUT under. Only a tag will
	// do: under a digest the version is born with no tag, which is what a
	// cleanup deletes.
	if err := tr.Reference.ValidateReferenceAsTag(); err != nil {
		return errors.Wrapf(err, "unexpected repository format. expected: %q, actual: %q", []string{"<repository>:<tag>"}, to)
	}

	tr.Client = &auth.Client{
		Client: retry.DefaultClient,
		Cache:  auth.NewCache(),
		Credential: auth.StaticCredential(tr.Reference.Host(), auth.Credential{
			Username: "user", // Any string but empty
			Password: token,
		}),
	}

	if !options.force {
		_, err := tr.Resolve(ctx, tr.Reference.Reference)
		if err == nil {
			return errors.Errorf("tag %q already exists in %q", tr.Reference.Reference, tr.Reference.Repository)
		}
		if !errors.Is(err, errdef.ErrNotFound) {
			return errors.Wrap(err, "check existing tags")
		}
	}

	// On one registry, the blobs are mounted from the source rather than
	// downloaded and uploaded again: the registry links the blob it already has
	// into the destination. A mount needs the token to read the source, which
	// it can, as the source is read with no token at all. A registry that does
	// not mount a blob answers with an upload, which oras goes on with as
	// without mounting, and any other answer fails the copy, as a failed upload
	// does.
	copyOpts := oras.DefaultCopyOptions
	if fr.Reference.Registry == tr.Reference.Registry {
		copyOpts.MountFrom = func(context.Context, ocispec.Descriptor) ([]string, error) {
			return []string{fr.Reference.Repository}, nil
		}
		copyOpts.OnMounted = func(_ context.Context, desc ocispec.Descriptor) error {
			slog.Info("Mounted", slog.String("from", fr.Reference.Repository), slog.String("to", tr.Reference.Repository), slog.String("digest", desc.Digest.String()))
			return nil
		}
	}

	if _, err := oras.Copy(ctx, fr, fr.Reference.Reference, tr, tr.Reference.Reference, copyOpts); err != nil {
		return errors.Wrapf(err, "copy from %q to %q", from, to)
	}

	return nil
}
