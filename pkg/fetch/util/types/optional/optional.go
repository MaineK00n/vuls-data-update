// Package optional holds a JSON member that a source may leave out, send as
// null, or give a value, so a fetcher writes it back the way it came.
//
// A pointer tells null from a value, and omitzero tells absent from present,
// but a *T with omitzero reads null as nil and so leaves it out. Value keeps
// all three apart. Tag a Value field omitzero: an absent member is the zero
// Value, which omitzero leaves out, and without it it would be written as null.
package optional

import (
	"encoding/json/jsontext"
	"encoding/json/v2"

	"github.com/pkg/errors"
)

// Value is a JSON member that may be absent, null, or a T.
type Value[T any] struct {
	present bool
	value   *T
}

// Of returns a Value holding v.
func Of[T any](v T) Value[T] {
	return Value[T]{present: true, value: &v}
}

// Null returns a Value that is present and null.
func Null[T any]() Value[T] {
	return Value[T]{present: true}
}

// IsZero reports whether the member is absent, for omitzero.
func (v Value[T]) IsZero() bool {
	return !v.present
}

// IsNull reports whether the member is present and null.
func (v Value[T]) IsNull() bool {
	return v.present && v.value == nil
}

// Get returns the value, and false if the member is absent or null.
func (v Value[T]) Get() (T, bool) {
	if v.value == nil {
		var zero T
		return zero, false
	}
	return *v.value, true
}

// MarshalJSONTo writes the value, or null. It is not called for an absent
// member of a field tagged omitzero.
func (v Value[T]) MarshalJSONTo(enc *jsontext.Encoder) error {
	if v.value == nil {
		if err := enc.WriteToken(jsontext.Null); err != nil {
			return errors.Wrap(err, "write null")
		}
		return nil
	}
	if err := json.MarshalEncode(enc, *v.value); err != nil {
		return errors.Wrap(err, "marshal value")
	}
	return nil
}

// UnmarshalJSONFrom reads a present member: null, or a T. An absent member is
// never read, so it stays the zero Value.
func (v *Value[T]) UnmarshalJSONFrom(dec *jsontext.Decoder) error {
	if dec.PeekKind() == 'n' {
		if _, err := dec.ReadToken(); err != nil {
			return errors.Wrap(err, "read null")
		}
		*v = Null[T]()
		return nil
	}

	var t T
	if err := json.UnmarshalDecode(dec, &t); err != nil {
		return errors.Wrap(err, "unmarshal value")
	}
	*v = Of(t)
	return nil
}
