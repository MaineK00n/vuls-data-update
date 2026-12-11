package cp

import (
	"context"

	"github.com/pkg/errors"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"

	utilOras "github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/util/oras"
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
	fr.Client = utilOras.NewClient()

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
		Client: utilOras.NewHTTPClient(),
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

	if _, err := oras.Copy(ctx, fr, fr.Reference.Reference, tr, tr.Reference.Reference, oras.DefaultCopyOptions); err != nil {
		return errors.Wrapf(err, "copy from %q to %q", from, to)
	}

	return nil
}
