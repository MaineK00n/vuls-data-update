// Package xz reads an xz stream, making a body cut off at a block boundary an
// error.
//
// github.com/ulikunitz/xz takes a body that ends where the header of the next
// block would start as the end of the stream, without reading the index and
// footer that close it (ulikunitz/xz#83). A download cut off right after a
// block is then read as a complete, shorter stream. Remove this package once
// a release of ulikunitz/xz with the fix is in go.mod.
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
// padding.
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

	n, err := r.xr.Read(p)
	if err != io.EOF {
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
	n     int64
	tail  [footerSize]byte
	zeros int64
}

func (t *tailReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)

	t.n += int64(n)
	i := n - 1
	for i >= 0 && p[i] == 0 {
		i--
	}
	switch {
	case i < 0:
		t.zeros += int64(n)
	default:
		// the zeros so far, followed by a non-zero byte, were not padding
		t.push(make([]byte, min(t.zeros, footerSize)))
		t.push(p[:i+1])
		t.zeros = int64(n - (i + 1))
	}
	return n, err
}

func (t *tailReader) push(bs []byte) {
	switch {
	case len(bs) >= footerSize:
		copy(t.tail[:], bs[len(bs)-footerSize:])
	default:
		copy(t.tail[:], t.tail[len(bs):])
		copy(t.tail[footerSize-len(bs):], bs)
	}
}

// checkEnd reads the rest of the body, and reports whether it ended with a
// stream footer and stream padding, a multiple of 4 zero bytes.
func (t *tailReader) checkEnd() error {
	n, err := io.Copy(io.Discard, t)
	if err != nil {
		return errors.Wrap(err, "read the rest of the body")
	}
	if n > 0 {
		return errors.Errorf("unexpected end of xz streams. expected: the end of the body, actual: %d bytes after", n)
	}
	if t.zeros%4 != 0 {
		return errors.Errorf("unexpected stream padding. expected: a multiple of 4 zero bytes, actual: %d", t.zeros)
	}
	if t.n-t.zeros < footerSize || !bytes.Equal(t.tail[10:], []byte("YZ")) || binary.LittleEndian.Uint32(t.tail[:4]) != crc32.ChecksumIEEE(t.tail[4:10]) {
		return errors.Errorf("unexpected end of xz streams. expected: a stream footer, actual: %x", t.tail[max(0, footerSize-int(t.n-t.zeros)):])
	}
	return nil
}
