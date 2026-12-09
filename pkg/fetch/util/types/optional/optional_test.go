package optional_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/MaineK00n/vuls-data-update/pkg/fetch/util/types/optional"
)

type record struct {
	S optional.Value[string]   `json:"s,omitzero"`
	F optional.Value[float64]  `json:"f,omitzero"`
	L optional.Value[[]string] `json:"l,omitzero"`
}

func TestValue_roundTrip(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{name: "absent", in: `{}`},
		{name: "null", in: `{"s":null,"f":null,"l":null}`},
		{name: "empty", in: `{"s":"","f":0,"l":[]}`},
		{name: "value", in: `{"s":"x","f":1.5,"l":["a"]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r record
			if err := json.Unmarshal([]byte(tt.in), &r); err != nil {
				t.Fatal("unexpected error:", err)
			}
			got, err := json.Marshal(r)
			if err != nil {
				t.Fatal("unexpected error:", err)
			}
			if string(got) != tt.in {
				t.Errorf("round trip = %s, want %s", got, tt.in)
			}
		})
	}
}

func TestValue_accessors(t *testing.T) {
	tests := []struct {
		name     string
		v        optional.Value[string]
		wantZero bool
		wantNull bool
		want     string
		wantOK   bool
	}{
		{name: "absent", v: optional.Value[string]{}, wantZero: true},
		{name: "null", v: optional.Null[string](), wantNull: true},
		{name: "empty", v: optional.Of(""), want: "", wantOK: true},
		{name: "value", v: optional.Of("x"), want: "x", wantOK: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.v.IsZero(); got != tt.wantZero {
				t.Errorf("IsZero() = %v, want %v", got, tt.wantZero)
			}
			if got := tt.v.IsNull(); got != tt.wantNull {
				t.Errorf("IsNull() = %v, want %v", got, tt.wantNull)
			}
			got, ok := tt.v.Get()
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("Get() = (%q, %v), want (%q, %v)", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestValue_unmarshalError(t *testing.T) {
	var r record
	if err := json.Unmarshal([]byte(`{"s":1}`), &r); err == nil {
		t.Error("expected error has not occurred")
	}
	if !r.S.IsZero() {
		t.Errorf("S = %+v, want absent after a failed decode", r.S)
	}
}
