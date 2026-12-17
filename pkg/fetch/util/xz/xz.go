// Package xz reads an xz stream, making a body cut off at a block boundary an
// error.
//
// github.com/ulikunitz/xz takes a body that ends where the header of the next
// block would start as the end of the stream, without reading the index and
// footer that close it (ulikunitz/xz#83). A download cut off right after a
// block is then read as a complete, shorter stream. Remove this package once
// a release of ulikunitz/xz with the fix is in go.mod.
//
// The end it checks is that of the body, not of the stream: a stream footer,
// followed by nothing but stream padding. A block ends with its check (CRC32,
// CRC64 or SHA-256), so a body cut off right after one ends in what reads as a
// footer by a chance of about 1 in 2^48. A stream without a check is the
// exception: its blocks end with their data, so a cut right after a block
// whose data ends in a stream footer, as an xz file stored in it does, reads
// as whole. Only the decoder, reading the index after the last block, can
// tell the two apart.
package xz

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"io"

	"github.com/pkg/errors"
	"github.com/ulikunitz/xz"
)

// footerSize is the size of an xz stream footer: the CRC32 of the backward
// size and stream flags, those 6 bytes, and the magic "YZ".
const footerSize = 12

// Reader decompresses the xz streams of the body it was made from. At the end
// of the streams it also reads the rest of the body, and reports io.EOF only
// if the body ended with a stream footer, followed by nothing but stream
// padding. Once it has reported io.EOF or an error, it reports the same on
// every later Read.
//
// A reader stopping before the end, as tar.Reader does at the end of the
// archive or xml.Decoder at the end of the root element, has not seen the end
// of the body: read it to the end (io.Copy(io.Discard, r)) after.
type Reader struct {
	xr   *xz.Reader
	body *tailReader
	err  error
}

// NewReader returns a Reader of the xz streams r holds.
func NewReader(r io.Reader) (*Reader, error) {
	body := &tailReader{r: r}
	xr, err := xz.NewReader(body)
	if err != nil {
		return nil, errors.Wrap(err, "create xz reader")
	}
	return &Reader{xr: xr, body: body}, nil
}

func (r *Reader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}

	// An error is kept, as the end is: xz.Reader does not always repeat one
	// (after "xz: wrong checksum for index" it reports io.EOF), and a reader
	// that missed it, as xml.Decoder does when what it decodes is in its
	// buffer already, would read a clean end after it.
	n, err := r.xr.Read(p)
	if err != io.EOF {
		r.err = err
		return n, err
	}

	r.err = io.EOF
	if err := r.body.checkEnd(); err != nil {
		r.err = err
	}
	return n, r.err
}

// tailReader keeps the last footerSize bytes read through it but for the
// zero bytes that end it, which are stream padding when the body is whole.
type tailReader struct {
	r     io.Reader
	tail  []byte
	zeros int
}

func (t *tailReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)

	i := n - 1
	for i >= 0 && p[i] == 0 {
		i--
	}
	switch {
	case i < 0:
		t.zeros += n
	default:
		// the zeros so far, followed by a non-zero byte, were not padding
		var zeros [footerSize]byte
		t.tail = append(t.tail, zeros[:min(t.zeros, footerSize)]...)
		t.tail = append(t.tail, p[max(0, i+1-footerSize):i+1]...)
		// moved to the front, so that the appends above reuse the array
		t.tail = t.tail[:copy(t.tail, t.tail[max(0, len(t.tail)-footerSize):])]
		t.zeros = n - (i + 1)
	}
	return n, err
}

// checkEnd reads the rest of the body, which the xz reader has read to its
// end when it reports io.EOF, and reports whether it ended with a stream
// footer followed by stream padding, a multiple of 4 zero bytes.
func (t *tailReader) checkEnd() error {
	if _, err := io.Copy(io.Discard, t); err != nil {
		return errors.Wrap(err, "read the rest of the body")
	}
	if len(t.tail) < footerSize || t.zeros%4 != 0 || !bytes.Equal(t.tail[10:], []byte("YZ")) || binary.LittleEndian.Uint32(t.tail[:4]) != crc32.ChecksumIEEE(t.tail[4:10]) {
		return errors.Errorf("unexpected end of xz streams. expected: a stream footer followed by a multiple of 4 zero bytes, actual: %x followed by %d zero bytes", t.tail, t.zeros)
	}
	return nil
}
