package errata_test

import (
	"net/http"
	"net/http/httptest"
	"path"
	"path/filepath"
	"testing"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/openbsd/errata"
	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

// The fixtures are the patch tree's index and archives and the errata pages as
// served, cut down to a few releases and a few files of each: 8.0, with its
// patches signed and filed under common/ as every release since 5.6 has them;
// 3.9, with unsigned patches filed under common/ or under the architecture they
// are for; and 2.2, with a README and a binary beside its patches.
//
// Each case names the patch tree it is served and the errata pages apart. An
// error case breaks one of the two and is served the other one whole, so that
// it fails at the check it is named for or not at all.
func TestFetch(t *testing.T) {
	tests := []struct {
		name     string
		patches  string
		errata   string
		golden   string
		cut      bool
		hasError bool
	}{
		{
			// 2.2's archive holds a binary, which is left out, and 3.9's an
			// architecture directory with nothing in it. 8.1 is listed
			// without its archive, as a release is until the archives are
			// next built.
			name:    "happy",
			patches: "testdata/fixtures/happy/patches",
			errata:  "testdata/fixtures/happy/errata",
			golden:  "testdata/golden/happy",
		},
		{
			name:    "cut off body",
			patches: "testdata/fixtures/happy/patches",
			errata:  "testdata/fixtures/happy/errata",
			golden:  "testdata/golden/happy",
			cut:     true,
		},
		{
			name:     "archive not found",
			patches:  "testdata/fixtures/archive-not-found/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			name:     "broken archive",
			patches:  "testdata/fixtures/broken-archive/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// 8.0.tar.gz with its checksum altered. Every entry inflates as
			// before; only reading on past the end of the archive reaches the
			// checksum.
			name:     "archive checksum mismatch",
			patches:  "testdata/fixtures/checksum-mismatch/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// 8.0.tar.gz stops after its last entry, at a block boundary,
			// without the two zero blocks that end an archive.
			name:     "archive without end marker",
			patches:  "testdata/fixtures/archive-without-end-marker/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// 8.0.tar.gz is a gzip stream with nothing in it, which the tar
			// reader takes for an archive with no file in it. 3.9.tar.gz is
			// whole, so the fetch has written something by then.
			name:     "empty archive payload",
			patches:  "testdata/fixtures/empty-archive-payload/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// 8.0.tar.gz stops after the pax header of an entry, ahead of the
			// entry itself. The tar reader takes in the header's two blocks,
			// as many as the end of an archive has, and then finds the stream
			// at an end where the entry's own header would be.
			name:     "archive cut after a pax header",
			patches:  "testdata/fixtures/archive-cut-after-pax-header/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// 8.0.tar.gz holds the pax header of an entry and then ends, two
			// zero blocks where the entry's own header would be. The reader
			// takes in the header looking for the entry and finds the end.
			name:     "orphaned pax header",
			patches:  "testdata/fixtures/orphaned-pax-header/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// 8.0.tar.gz holds two archives, one after the other in one gzip
			// stream. The tar reader stops at the end of the first, and the
			// second is what is left of the stream after it.
			name:     "two archives in one stream",
			patches:  "testdata/fixtures/two-archives-in-one-stream/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// 8.0.tar.gz holding 7.9/common/001_ppp.patch.sig.
			name:     "path outside release",
			patches:  "testdata/fixtures/path-outside-release/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// 8.0.tar.gz holding 8.0/../../../../escape, which starts with
			// its release and leaves it, and the output directory, once
			// joined.
			name:     "path escaping release",
			patches:  "testdata/fixtures/path-escaping-release/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// A patch in UTF-16, NUL bytes and all, in a release that ships
			// no binaries.
			name:     "binary in a later release",
			patches:  "testdata/fixtures/binary-in-later-release/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			name:     "symlink entry",
			patches:  "testdata/fixtures/symlink-entry/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// Which FileInfo takes for a regular file holding nothing.
			name:     "hard link entry",
			patches:  "testdata/fixtures/hardlink-entry/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			name:     "no archive",
			patches:  "testdata/fixtures/no-archive/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			// The patch tree's index comes back as far as the row of
			// 2.2.tar.gz, which is served, and no further.
			name:     "patch index cut off",
			patches:  "testdata/fixtures/patch-index-cut-off/patches",
			errata:   "testdata/fixtures/happy/errata",
			hasError: true,
		},
		{
			name:     "errata page not found",
			patches:  "testdata/fixtures/errata-page-not-found/patches",
			errata:   "testdata/fixtures/errata-page-not-found/errata",
			hasError: true,
		},
		{
			// errata80.html comes back empty, and errata39.html whole.
			name:     "empty errata page",
			patches:  "testdata/fixtures/happy/patches",
			errata:   "testdata/fixtures/empty-errata-page/errata",
			hasError: true,
		},
		{
			// errata80.html is served the page of 3.9, an errata page all the
			// same.
			name:     "errata page of another release",
			patches:  "testdata/fixtures/happy/patches",
			errata:   "testdata/fixtures/errata-page-of-another-release/errata",
			hasError: true,
		},
		{
			// errata80.html comes back as far as its title, with the right
			// release in it, and no further.
			name:     "errata page cut after its title",
			patches:  "testdata/fixtures/happy/patches",
			errata:   "testdata/fixtures/errata-page-cut-after-title/errata",
			hasError: true,
		},
		{
			name:     "no errata page",
			patches:  "testdata/fixtures/no-errata-page/patches",
			errata:   "testdata/fixtures/no-errata-page/errata",
			hasError: true,
		},
		{
			// errata.html comes back as far as its link to errata39.html,
			// which is served, and no further.
			name:     "errata.html cut off",
			patches:  "testdata/fixtures/happy/patches",
			errata:   "testdata/fixtures/errata-index-cut-off/errata",
			hasError: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The patch tree's index and archives are on ftp.openbsd.org, the
			// errata pages at the root of www.openbsd.org.
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch dir, file := path.Split(r.URL.Path); {
				case r.Host == "ftp.openbsd.org" && dir == "/pub/OpenBSD/patches/":
					if file == "" {
						file = "index.html"
					}
					http.ServeFile(w, r, filepath.Join(tt.patches, file))
				case r.Host == "www.openbsd.org" && dir == "/":
					http.ServeFile(w, r, filepath.Join(tt.errata, file))
				default:
					http.NotFound(w, r)
				}
			}))

			hc, retry := ts.Client(), 0
			var cut *utiltest.CutBody
			if tt.cut {
				cut = &utiltest.CutBody{Next: hc.Transport, After: 16, Err: errors.New("stream error: stream ID 1; INTERNAL_ERROR; received from peer")}
				hc, retry = &http.Client{Transport: cut}, 1
			}

			dir := t.TempDir()
			err := errata.Fetch(errata.WithHTTPClient(hc), errata.WithDir(dir), errata.WithRetry(retry))
			if cut != nil && !cut.Cut() {
				t.Error("no response was cut off")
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
