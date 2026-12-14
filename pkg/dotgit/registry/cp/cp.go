package cp

import (
	"context"
	"io"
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
	// into the destination. The hosts are compared, as oras sends the requests
	// for docker.io to registry-1.docker.io. A registry that does not mount a
	// blob answers with an upload, which oras goes on with. A mount is only a
	// shortcut, so one that fails before the registry starts an upload is
	// followed by a push of the blob, as a copy without mounting makes (see
	// mountOrPush).
	var dst oras.Target = tr
	copyOpts := oras.DefaultCopyOptions
	if fr.Reference.Host() == tr.Reference.Host() {
		dst = mountOrPush{Repository: tr}
		copyOpts.MountFrom = func(context.Context, ocispec.Descriptor) ([]string, error) {
			return []string{fr.Reference.Repository}, nil
		}
		copyOpts.OnMounted = func(_ context.Context, desc ocispec.Descriptor) error {
			slog.Info("Mounted", slog.String("from", fr.Reference.Repository), slog.String("to", tr.Reference.Repository), slog.String("digest", desc.Digest.String()))
			return nil
		}
	}

	if _, err := oras.Copy(ctx, fr, fr.Reference.Reference, dst, tr.Reference.Reference, copyOpts); err != nil {
		return errors.Wrapf(err, "copy from %q to %q", from, to)
	}

	return nil
}

// mountOrPush is a repository whose Mount pushes the blob instead when the
// mount fails before the registry starts an upload: when the registry refuses
// it, or will not let the token read the source, which a mount asks for. Once
// the registry has started an upload, as it does for a blob it does not mount,
// Mount goes on with that upload. The distribution spec makes it an upload
// session as a push starts one, so what fails there would fail a push too.
type mountOrPush struct {
	*remote.Repository
}

func (r mountOrPush) Mount(ctx context.Context, desc ocispec.Descriptor, fromRepo string, getContent func() (io.ReadCloser, error)) error {
	uploading := false
	err := r.Repository.Mount(ctx, desc, fromRepo, func() (io.ReadCloser, error) {
		uploading = true
		return getContent()
	})
	if err == nil || uploading {
		return err
	}
	// Once the copy is cancelled, the push would fail as the mount did.
	if ctx.Err() != nil {
		return err
	}

	slog.Warn("Push the blob, as mounting it failed", slog.String("from", fromRepo), slog.String("to", r.Reference.Repository), slog.String("digest", desc.Digest.String()), slog.String("err", err.Error()))

	rc, err := getContent()
	if err != nil {
		return errors.Wrapf(err, "fetch %s", desc.Digest)
	}
	defer rc.Close()

	if err := r.Push(ctx, desc, rc); err != nil {
		return errors.Wrapf(err, "push %s", desc.Digest)
	}
	return nil
}
