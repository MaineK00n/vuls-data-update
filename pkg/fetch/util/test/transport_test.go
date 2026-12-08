package test_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	utiltest "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/test"
)

func TestCutBody(t *testing.T) {
	tests := []struct {
		name string
		// body is what the server answers every request with.
		body  string
		after int
		err   error
		// want and wantErr are, request by request, the body read and the
		// message of the error it is read with, "" for none.
		want    []string
		wantErr []string
		wantCut bool
	}{
		{
			// The first body fails after its first 3 bytes, and the second
			// is read whole.
			name:    "cut",
			body:    "0123456789",
			after:   3,
			err:     errors.New("stream error: stream ID 1; INTERNAL_ERROR; received from peer"),
			want:    []string{"012", "0123456789"},
			wantErr: []string{"stream error: stream ID 1; INTERNAL_ERROR; received from peer", ""},
			wantCut: true,
		},
		{
			// A body of just After bytes is read whole, and then fails as if
			// more were to come.
			name:    "body as long as the cut",
			body:    "0123456789",
			after:   10,
			err:     errors.New("stream error: stream ID 1; INTERNAL_ERROR; received from peer"),
			want:    []string{"0123456789", "0123456789"},
			wantErr: []string{"stream error: stream ID 1; INTERNAL_ERROR; received from peer", ""},
			wantCut: true,
		},
		{
			// A body shorter than After is read whole, and nothing is cut.
			name:    "body too short",
			body:    "0123456789",
			after:   20,
			err:     errors.New("stream error: stream ID 1; INTERNAL_ERROR; received from peer"),
			want:    []string{"0123456789", "0123456789"},
			wantErr: []string{"", ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, tt.body)
			}))

			transport := &utiltest.CutBody{Next: ts.Client().Transport, After: tt.after, Err: tt.err}
			client := &http.Client{Transport: transport}
			for i := range tt.want {
				got, err := func() (string, error) {
					resp, err := client.Get("https://example.com/")
					if err != nil {
						t.Fatal("unexpected error:", err)
					}
					defer resp.Body.Close()
					bs, err := io.ReadAll(resp.Body)
					return string(bs), err
				}()
				var gotErr string
				if err != nil {
					gotErr = err.Error()
				}
				if gotErr != tt.wantErr[i] {
					t.Errorf("response %d: err = %q, want %q", i, gotErr, tt.wantErr[i])
				}
				if got != tt.want[i] {
					t.Errorf("response %d: body = %q, want %q", i, got, tt.want[i])
				}
			}
			if got := transport.Cut(); got != tt.wantCut {
				t.Errorf("Cut() = %v, want %v", got, tt.wantCut)
			}
		})
	}
}
