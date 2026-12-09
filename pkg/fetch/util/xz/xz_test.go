package xz_test

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"

	utilxz "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/xz"
)

func TestReader(t *testing.T) {
	tests := []struct {
		name    string
		file    string
		wantErr bool
	}{
		{
			name: "one block",
			file: "single-block.xz",
		},
		{
			name: "four blocks",
			file: "multi-block.xz",
		},
		{
			name: "two streams",
			file: "multi-stream.xz",
		},
		{
			name: "stream padding",
			file: "padding.xz",
		},
		{
			name:    "stream padding not a multiple of 4",
			file:    "odd-padding.xz",
			wantErr: true,
		},
		{
			// what ulikunitz/xz reads as a complete stream
			name:    "cut off between the second and third blocks",
			file:    "cut-between-blocks.xz",
			wantErr: true,
		},
		{
			// what ulikunitz/xz reads as a complete stream
			name:    "cut off after the last block, before the index",
			file:    "cut-before-index.xz",
			wantErr: true,
		},
		{
			// what ulikunitz/xz reads as a complete stream
			name:    "cut off between blocks of the second stream",
			file:    "cut-in-second-stream.xz",
			wantErr: true,
		},
		{
			name:    "cut off in the footer",
			file:    "cut-in-footer.xz",
			wantErr: true,
		},
		{
			name:    "data after the stream",
			file:    "trailing-data.xz",
			wantErr: true,
		},
		{
			// ulikunitz/xz reports the error with the last bytes, and io.EOF
			// on the next Read
			name:    "an index with a wrong checksum",
			file:    "wrong-index-checksum.xz",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		for _, oneByte := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, one byte at a time: %t", tt.name, oneByte), func(t *testing.T) {
				f, err := os.Open(filepath.Join("testdata", tt.file))
				if err != nil {
					t.Fatalf("open %s: %v", tt.file, err)
				}
				defer f.Close()

				// one byte at a time, the zeros of a block are read apart from
				// what follows them
				var body io.Reader = f
				if oneByte {
					body = iotest.OneByteReader(f)
				}

				r, err := utilxz.NewReader(body)
				if err != nil {
					t.Fatalf("NewReader() error = %v", err)
				}
				_, err = io.Copy(io.Discard, r)
				if (err != nil) != tt.wantErr {
					t.Errorf("read error = %v, wantErr %v", err, tt.wantErr)
				}
				// The end is reported again, as io.EOF or as the same error,
				// to a reader that missed it, as xml.Decoder does when what it
				// decodes is in its buffer already.
				want := cmp.Or(err, io.EOF)
				if _, err := r.Read(make([]byte, 1)); !errors.Is(err, want) {
					t.Errorf("Read() after the end error = %v, want %v", err, want)
				}
			})
		}
	}
}
