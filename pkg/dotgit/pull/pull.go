package pull

import (
	"context"
	"encoding/json/v2"
	stderrors "errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/pkg/errors"
	"oras.land/oras-go/v2"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/errcode"
	"oras.land/oras-go/v2/registry/remote/retry"

	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/contains"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/util"
)

type options struct {
	dir      string
	checkout string
	restore  bool

	// retryWait is the wait before the first retry of a layer whose download
	// broke off, doubled for each one after. It is only ever changed by
	// WithRetryWait, which lives in export_test.go and is therefore absent from
	// the production build.
	retryWait time.Duration

	// requestRetryWait is the wait before the first retry of a request that
	// the registry answered with an error a retry may change, doubled for
	// each one after. It is only ever changed by WithRequestRetryWait, which
	// lives in export_test.go and is therefore absent from the production
	// build.
	requestRetryWait time.Duration
}

// layerRetryMax is the number of retries of a layer whose download broke off.
const layerRetryMax = 3

// requestRetryMax is the number of retries of a request that the registry, or
// its token service, answered with an error a retry may change.
const requestRetryMax = 6

type Option interface {
	apply(*options)
}

type dirOption string

func (d dirOption) apply(opts *options) {
	opts.dir = string(d)
}

func WithDir(dir string) Option {
	return dirOption(dir)
}

type checkoutOption string

func (c checkoutOption) apply(opts *options) {
	opts.checkout = string(c)
}

// WithCheckout sets what Pull checks out after the pull: a branch, a tag or a
// commit, main by default, or nothing for "". A full hash is checked out as
// the commit it names, as contains and show read it, even where a branch has
// it as its name. A branch whose name has the hex digits of the other kind of
// hash, such as 64 in a repository of SHA-1 hashes, is checked out at its
// commit, detached. If checkout names nothing in the pulled dotgit, such as a
// commit pinned before vuls-data-db truncated the history, errors.Is matches
// the error with contains.ErrCommitNotFound. It does not when Pull cannot
// tell: for a name that begins with "-", or holds "..." or ":", for one with
// an abbreviated hash that more than one object begins with, such as 01d6 or
// 01d6~1, or when git cannot be run or fails on the repository.
func WithCheckout(checkout string) Option {
	return checkoutOption(checkout)
}

type restoreOption bool

func (r restoreOption) apply(opts *options) {
	opts.restore = bool(r)
}

func WithRestore(restore bool) Option {
	return restoreOption(restore)
}

func Pull(repository string, opts ...Option) error {
	options := &options{
		dir:              filepath.Join(util.CacheDir(), "dotgit"),
		checkout:         "main",
		restore:          false,
		retryWait:        5 * time.Second,
		requestRetryWait: time.Second,
	}

	for _, opt := range opts {
		opt.apply(options)
	}

	slog.Info("Pull dotgit", slog.String("repository", repository))

	ctx := context.TODO()

	repo, err := remote.NewRepository(repository)
	if err != nil {
		return errors.Wrapf(err, "create client for %s", repository)
	}
	if repo.Reference.Reference == "" {
		return errors.Errorf("unexpected repository format. expected: %q, actual: %q", []string{"<repository>@<digest>", "<repository>:<tag>", "<repository>:<tag>@<digest>"}, repository)
	}
	repo.Client = newClient(options.requestRetryWait)

	if err := os.RemoveAll(filepath.Join(options.dir, repo.Reference.Registry, repo.Reference.Repository, repo.Reference.Reference)); err != nil {
		return errors.Wrapf(err, "remove %s", filepath.Join(options.dir, repo.Reference.Registry, repo.Reference.Repository, repo.Reference.Reference))
	}

	_, r, err := oras.Fetch(ctx, repo, repo.Reference.Reference, oras.DefaultFetchOptions)
	if err != nil {
		return errors.Wrap(err, "fetch manifest")
	}
	defer r.Close()

	var manifest ocispec.Manifest
	if err := json.UnmarshalRead(r, &manifest); err != nil {
		return errors.Wrap(err, "decode manifest")
	}

	l := func() *ocispec.Descriptor {
		for _, l := range manifest.Layers {
			if l.MediaType == "application/vnd.vulsio.vuls-data-db.dotgit.layer.v1.tar+zstd" {
				return &l
			}
		}
		return nil
	}()
	if l == nil {
		return errors.Errorf("not found digest and filename from layers, actual layers: %#v", manifest.Layers)
	}

	if err := pullLayer(ctx, repo, *l, filepath.Join(options.dir, repo.Reference.Registry, repo.Reference.Repository, repo.Reference.Reference), options.retryWait); err != nil {
		return errors.Wrap(err, "pull layer")
	}

	if options.checkout != "" {
		if _, err := util.Git("-C", filepath.Join(options.dir, repo.Reference.Registry, repo.Reference.Repository, repo.Reference.Reference), "show-ref", "--verify", "--quiet", fmt.Sprintf("refs/heads/%s", options.checkout)); err != nil || fullHash(options.checkout) { // tag, commit or full hash
			// rev-parse, and so contains and show, read a full hash as the
			// object it names, even where a branch has it as its name: git
			// ignores such a branch there, and warns that it may have been
			// made by mistake. switch takes a name for a branch first, even
			// with --detach, so it would check the branch out instead. No
			// branch name holds a "^", so switch reads <hash>^{commit} as
			// rev-parse does. For a name of the other length, as 40 hex
			// digits in a repository of SHA-256 hashes, rev-parse reads the
			// branch, whose commit is then checked out, detached.
			rev := options.checkout
			if err == nil {
				rev = fmt.Sprintf("%s^{commit}", options.checkout)
			}
			if _, err := util.Git("-C", filepath.Join(options.dir, repo.Reference.Registry, repo.Reference.Repository, repo.Reference.Reference), "switch", "--detach", rev); err != nil {
				// switch reports a commit that is not in the repository
				// as "unable to read tree", which reads like corruption,
				// so if rev-parse finds that the target names nothing in
				// the repository either, say so in front of the error of
				// switch. Asking only after a failure lets every name
				// switch accepts reach it as before. rev-parse is not
				// asked about a name that switch reads otherwise: one
				// that begins with "-", the previous branch or an option,
				// or A...B, the merge base of A and B. Nor is it asked
				// about one with a ":", which no branch or tag has, as it
				// would read the ^{object} it is asked with as part of the
				// path in <rev>:<path>, or of the text in :/<text>. For
				// those, and when rev-parse cannot tell, as for an
				// abbreviated hash that more than one object begins with,
				// or when git cannot be run or fails on the repository,
				// the error of switch, which says how it failed, is
				// returned as it is.
				if !strings.HasPrefix(options.checkout, "-") && !strings.Contains(options.checkout, "...") && !strings.Contains(options.checkout, ":") && missing(filepath.Join(options.dir, repo.Reference.Registry, repo.Reference.Repository, repo.Reference.Reference), options.checkout) {
					return notInRepository(errors.Wrapf(err, "switch to %s", options.checkout), repository, options.checkout)
				}
				return errors.Wrapf(err, "switch to %s", options.checkout)
			}
		} else { // branch
			if _, err := util.Git("-C", filepath.Join(options.dir, repo.Reference.Registry, repo.Reference.Repository, repo.Reference.Reference), "switch", options.checkout); err != nil {
				return errors.Wrapf(err, "switch to %s", options.checkout)
			}
		}
	}

	if options.restore {
		// A repository whose every file has been deleted has nothing to
		// restore, and "git restore ." reads a pathspec that matches
		// nothing as fatal. Nothing to do is not a failure, and this is
		// the repository a pull most needs to survive: it is what a fetch
		// that wrote nothing back leaves behind, and putting the files
		// back is what the pull is for.
		bs, err := util.Git("-C", filepath.Join(options.dir, repo.Reference.Registry, repo.Reference.Repository, repo.Reference.Reference), "ls-files")
		if err != nil {
			return errors.Wrap(err, "list files")
		}

		if len(bs) > 0 {
			// git writes the files one at a time by default. Unless the
			// git config says how many, use a worker per CPU (git 2.32 or
			// later). config --get fails when checkout.workers is unset,
			// or when the config cannot be read, which restore will then
			// report itself.
			args := []string{"-C", filepath.Join(options.dir, repo.Reference.Registry, repo.Reference.Repository, repo.Reference.Reference)}
			if _, err := util.Git("-C", filepath.Join(options.dir, repo.Reference.Registry, repo.Reference.Repository, repo.Reference.Reference), "config", "--get", "checkout.workers"); err != nil {
				args = append(args, "-c", "checkout.workers=0")
			}
			if _, err := util.Git(append(args, "restore", ".")...); err != nil {
				return errors.Wrap(err, "restore worktree")
			}
		}
	}

	return nil
}

// notInRepository wraps err, the error of switch, for a checkout target that
// is not in the dotgit pulled from repository: a commit, or a branch or a tag
// that is not there. vuls-data-db keeps only the last commits of a dotgit's
// history, so a commit pinned before it truncated the history is gone from a
// repository that is otherwise fine. errors.Is takes the error for
// contains.ErrCommitNotFound, so that a caller can tell the case.
func notInRepository(err error, repository, checkout string) error {
	return errors.Wrapf(commitNotFound{err: err}, "%s is not in %s, whose history may have been truncated or rewritten", checkout, repository)
}

// commitNotFound is err, for errors.Is to take as contains.ErrCommitNotFound.
// Its message, its chain, its cause for github.com/pkg/errors and what %+v
// prints of it are those of err, so that what git said, and where the error
// was wrapped, stay as they are.
type commitNotFound struct {
	err error
}

func (e commitNotFound) Error() string { return e.err.Error() }

func (e commitNotFound) Unwrap() error { return e.err }

func (e commitNotFound) Cause() error { return e.err }

func (e commitNotFound) Is(target error) bool { return target == contains.ErrCommitNotFound }

// Format prints err as fmt would print it with verb. A fmt.Formatter has no
// error to return, so the one of writing to s is dropped.
func (e commitNotFound) Format(s fmt.State, verb rune) {
	_, _ = fmt.Fprintf(s, fmt.FormatString(s, verb), e.err)
}

// missing reports whether target names nothing in the repository at dir: no
// object for a full hash, and nothing for a name. git rev-parse --verify
// --quiet says so by exiting with 1, and ^{object} makes it look a full hash
// up, which it prints as it is otherwise. It exits with 128 when it cannot
// tell, as when git does not trust the repository or cannot read its config,
// and there is no exit status when git cannot be run. It exits with 1 as well
// for an abbreviated hash that more than one object begins with, so for a
// target with an abbreviated hash in it, git rev-parse --disambiguate lists
// the objects that begin with it, and two or more make a target that git
// cannot tell about. target holds no ":", which would make rev-parse read
// ^{object} as part of a path.
func missing(dir, target string) bool {
	_, err := util.Git("-C", dir, "rev-parse", "--verify", "--quiet", "--end-of-options", fmt.Sprintf("%s^{object}", target))
	if ee, ok := stderrors.AsType[*exec.ExitError](err); !ok || ee.ExitCode() != 1 {
		return false
	}

	abbrev := abbreviation(target)
	if abbrev == "" {
		return true
	}
	bs, err := util.Git("-C", dir, "rev-parse", fmt.Sprintf("--disambiguate=%s", abbrev))
	return err == nil && strings.Count(string(bs), "\n") < 2
}

// abbreviation returns the hash, abbreviated or not, that git can read in
// target, or "" for none: 4 or more hex digits that make up the revision
// before the first "~" or "^", or that follow its last "-g", as in describe
// output such as v1.0-1-g01d6.
func abbreviation(target string) string {
	rev := target
	if i := strings.IndexAny(rev, "~^"); i >= 0 {
		rev = rev[:i]
	}
	if i := strings.LastIndex(rev, "-g"); i >= 0 {
		rev = rev[i+len("-g"):]
	}
	if len(rev) < 4 || strings.Trim(rev, "0123456789abcdefABCDEF") != "" {
		return ""
	}
	return rev
}

// fullHash reports whether name has the hex digits of a full hash, in either
// case: 40, as a SHA-1 hash has, or 64, as a SHA-256 hash has.
func fullHash(name string) bool {
	return (len(name) == 40 || len(name) == 64) && strings.Trim(name, "0123456789abcdefABCDEF") == ""
}

// newClient returns a client for the registry that is auth.DefaultClient but
// for how long it keeps retrying.
//
// ghcr.io, and its token service as well, at times answer 503 for a while. The
// retry policy of oras retries a request answered with a 5xx, a 408 or a 429,
// or that timed out, and the request for a token goes through it too, but it
// gives up after 5 retries that wait about 7 seconds in all, which such a while
// can outlast. Here the first retry waits wait, doubled for each one after up
// to requestRetryMax: about a minute in all for a wait of a second. A 429 that
// says how long to wait is waited for as long, up to the longest of those
// waits.
func newClient(wait time.Duration) *auth.Client {
	return &auth.Client{
		Client: &http.Client{
			Transport: &retry.Transport{
				Policy: func() retry.Policy {
					return &loggingPolicy{
						GenericPolicy: retry.GenericPolicy{
							Retryable: retry.DefaultPredicate,
							Backoff:   retry.ExponentialBackoff(wait, 2, 0.1),
							MinWait:   wait,
							MaxWait:   wait << (requestRetryMax - 1),
							MaxRetry:  requestRetryMax,
						},
					}
				},
			},
		},
		Header: auth.DefaultClient.Header.Clone(),
		Cache:  auth.DefaultCache,
	}
}

// loggingPolicy is GenericPolicy, but logs each retry it asks for, as
// pullLayer does, so that the log of a pull says what it went through.
type loggingPolicy struct {
	retry.GenericPolicy
}

func (p *loggingPolicy) Retry(attempt int, resp *http.Response, err error) (time.Duration, error) {
	wait, perr := p.GenericPolicy.Retry(attempt, resp, err)
	if perr != nil || wait < 0 {
		return wait, perr
	}

	attrs := []any{slog.Int("retry", attempt+1), slog.Duration("wait", wait)}
	if resp != nil {
		attrs = append(attrs, slog.Int("status", resp.StatusCode))
		if resp.Request != nil && resp.Request.URL != nil {
			// The query is left out: a redirect to the storage behind the
			// registry carries a signature that grants access for a while.
			attrs = append(attrs, slog.String("url", (&url.URL{Scheme: resp.Request.URL.Scheme, Host: resp.Request.URL.Host, Path: resp.Request.URL.Path}).String()))
		}
	}
	if err != nil {
		attrs = append(attrs, slog.String("err", err.Error()))
	}
	slog.Warn("Retry a request to the registry", attrs...)

	return wait, nil
}

// pullLayer fetches the layer and extracts it into dir.
//
// The layer is read straight into the extraction, so a connection that breaks
// off in the middle of the blob, as the storage behind ghcr.io now and then
// does with an HTTP/2 stream error or a connection reset, fails the extraction.
// The HTTP client of newClient retries a request that fails, but not a body it
// has already handed over, nor a connection that fails for anything but a dial
// timeout. So a download that breaks off, of the body or of the request, is
// retried here from an emptied dir. What fails otherwise is not retried, as
// another download does not change it: an answer of the registry, such as a
// blob that is not there, and an error of the extraction itself, such as a full
// disk.
func pullLayer(ctx context.Context, repo *remote.Repository, desc ocispec.Descriptor, dir string, wait time.Duration) error {
	for retry := 0; ; retry++ {
		retryable, err := func() (bool, error) {
			rc, err := repo.Fetch(ctx, desc)
			if err != nil {
				var errResp *errcode.ErrorResponse
				return !errors.As(err, &errResp) && !errors.Is(err, errdef.ErrNotFound) && ctx.Err() == nil, errors.Wrap(err, "fetch content")
			}
			defer rc.Close()

			r := &recordingReader{r: rc}
			if err := util.ExtractDotgitTarZst(r, dir); err != nil {
				return r.err() != nil, errors.Wrapf(err, "extract to %s", dir)
			}
			return false, nil
		}()
		if err == nil {
			return nil
		}
		if !retryable || retry >= layerRetryMax {
			return err
		}

		slog.Warn("Retry pulling the dotgit layer whose download broke off", slog.String("repository", repo.Reference.String()), slog.String("digest", desc.Digest.String()), slog.Int("retry", retry+1), slog.Duration("wait", wait), slog.String("err", err.Error()))

		if err := os.RemoveAll(dir); err != nil {
			return errors.Wrapf(err, "remove %s", dir)
		}

		select {
		case <-ctx.Done():
			return errors.Wrap(ctx.Err(), "wait to retry")
		case <-time.After(wait):
		}
		wait *= 2
	}
}

// recordingReader records the first error, io.EOF aside, that reading r
// returned, which tells a download that broke off apart from an extraction that
// failed. The zstd decoder reads ahead in a goroutine of its own, hence the
// lock.
type recordingReader struct {
	r io.Reader

	mu      sync.Mutex
	readErr error
}

func (r *recordingReader) Read(p []byte) (int, error) {
	n, err := r.r.Read(p)
	if err != nil && err != io.EOF {
		r.mu.Lock()
		if r.readErr == nil {
			r.readErr = err
		}
		r.mu.Unlock()
	}
	return n, err
}

func (r *recordingReader) err() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.readErr
}
