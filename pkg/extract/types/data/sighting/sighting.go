package sighting

import (
	"cmp"
	"time"
)

// Sighting is a report that a vulnerability was seen somewhere: mentioned,
// exploited, patched, and so on, as Type says.
type Sighting struct {
	Type      Type      `json:"type,omitempty"`
	Source    string    `json:"source,omitempty"`
	Timestamp time.Time `json:"timestamp,omitzero"`
}

type Type string

const (
	TypeSeen                    Type = "seen"
	TypePublishedProofOfConcept Type = "published-proof-of-concept"
	TypeExploited               Type = "exploited"
	TypeNotExploited            Type = "not-exploited"
	TypeConfirmed               Type = "confirmed"
	TypeNotConfirmed            Type = "not-confirmed"
	TypePatched                 Type = "patched"
	TypeNotPatched              Type = "not-patched"
)

func Compare(x, y Sighting) int {
	return cmp.Or(
		cmp.Compare(x.Type, y.Type),
		cmp.Compare(x.Source, y.Source),
		x.Timestamp.Compare(y.Timestamp),
	)
}
