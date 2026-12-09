package sighting_test

import (
	"testing"
	"time"

	sightingTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/sighting"
)

func TestCompare(t *testing.T) {
	type args struct {
		x sightingTypes.Sighting
		y sightingTypes.Sighting
	}
	tests := []struct {
		name string
		args args
		want int
	}{
		{
			name: "x == y",
			args: args{
				x: sightingTypes.Sighting{
					Type:      sightingTypes.TypeExploited,
					Source:    "The Shadowserver (honeypot/exploited-vulnerabilities) - (2026-10-04)",
					Timestamp: time.Date(2026, time.October, 5, 0, 12, 34, 0, time.UTC),
				},
				y: sightingTypes.Sighting{
					Type:      sightingTypes.TypeExploited,
					Source:    "The Shadowserver (honeypot/exploited-vulnerabilities) - (2026-10-04)",
					Timestamp: time.Date(2026, time.October, 5, 0, 12, 34, 0, time.UTC),
				},
			},
			want: 0,
		},
		{
			name: "x:type < y:type",
			args: args{
				x: sightingTypes.Sighting{Type: sightingTypes.TypeExploited, Source: "https://example.com/b"},
				y: sightingTypes.Sighting{Type: sightingTypes.TypeSeen, Source: "https://example.com/a"},
			},
			want: -1,
		},
		{
			name: "x:source > y:source",
			args: args{
				x: sightingTypes.Sighting{Type: sightingTypes.TypeSeen, Source: "https://infosec.exchange/@example/1"},
				y: sightingTypes.Sighting{Type: sightingTypes.TypeSeen, Source: "https://bsky.app/profile/example.bsky.social/post/1"},
			},
			want: +1,
		},
		{
			name: "x:timestamp < y:timestamp",
			args: args{
				x: sightingTypes.Sighting{Type: sightingTypes.TypeSeen, Source: "MISP/5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b", Timestamp: time.Date(2026, time.March, 30, 9, 15, 0, 0, time.UTC)},
				y: sightingTypes.Sighting{Type: sightingTypes.TypeSeen, Source: "MISP/5e6f7a8b-9c0d-4e1f-8a2b-3c4d5e6f7a8b", Timestamp: time.Date(2026, time.March, 30, 11, 0, 0, 0, time.UTC)},
			},
			want: -1,
		},
		{
			name: "x:no timestamp < y:timestamp",
			args: args{
				x: sightingTypes.Sighting{Type: sightingTypes.TypeSeen, Source: "https://example.com/"},
				y: sightingTypes.Sighting{Type: sightingTypes.TypeSeen, Source: "https://example.com/", Timestamp: time.Date(2026, time.March, 30, 11, 0, 0, 0, time.UTC)},
			},
			want: -1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sightingTypes.Compare(tt.args.x, tt.args.y); got != tt.want {
				t.Errorf("Compare() = %v, want %v", got, tt.want)
			}
		})
	}
}
