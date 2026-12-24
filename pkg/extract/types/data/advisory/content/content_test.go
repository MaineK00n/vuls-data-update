package content_test

import (
	"testing"
	"time"

	contentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	cweTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/cwe"
	referenceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/reference"
	severityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity"
	sightingTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/sighting"
)

func TestContent_Sort(t *testing.T) {
	type fields struct {
		ID          contentTypes.AdvisoryID
		Title       string
		Description string
		Severity    []severityTypes.Severity
		CWE         []cweTypes.CWE
		References  []referenceTypes.Reference
		Published   *time.Time
		Modified    *time.Time
		Optional    map[string]any
	}
	tests := []struct {
		name   string
		fields fields
	}{
		// TODO: Add test cases.
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &contentTypes.Content{
				ID:          tt.fields.ID,
				Title:       tt.fields.Title,
				Description: tt.fields.Description,
				Severity:    tt.fields.Severity,
				CWE:         tt.fields.CWE,
				References:  tt.fields.References,
				Published:   tt.fields.Published,
				Modified:    tt.fields.Modified,
				Optional:    tt.fields.Optional,
			}
			c.Sort()
		})
	}
}

func TestCompare(t *testing.T) {
	type args struct {
		x contentTypes.Content
		y contentTypes.Content
	}
	tests := []struct {
		name string
		args args
		want int
	}{
		{
			name: "x == y",
			args: args{
				x: contentTypes.Content{ID: "GHSA-223j-4rm8-mrmf", Sighting: []sightingTypes.Sighting{{Type: sightingTypes.TypeSeen, Source: "https://example.com/", Timestamp: time.Date(2026, time.March, 2, 10, 0, 0, 0, time.UTC)}}},
				y: contentTypes.Content{ID: "GHSA-223j-4rm8-mrmf", Sighting: []sightingTypes.Sighting{{Type: sightingTypes.TypeSeen, Source: "https://example.com/", Timestamp: time.Date(2026, time.March, 2, 10, 0, 0, 0, time.UTC)}}},
			},
			want: 0,
		},
		{
			name: "x:sighting < y:sighting",
			args: args{
				x: contentTypes.Content{ID: "GHSA-223j-4rm8-mrmf", Sighting: []sightingTypes.Sighting{{Type: sightingTypes.TypeExploited, Source: "https://example.com/"}}},
				y: contentTypes.Content{ID: "GHSA-223j-4rm8-mrmf", Sighting: []sightingTypes.Sighting{{Type: sightingTypes.TypeSeen, Source: "https://example.com/"}}},
			},
			want: -1,
		},
		{
			name: "x:no sighting < y:sighting",
			args: args{
				x: contentTypes.Content{ID: "GHSA-223j-4rm8-mrmf"},
				y: contentTypes.Content{ID: "GHSA-223j-4rm8-mrmf", Sighting: []sightingTypes.Sighting{{Type: sightingTypes.TypeSeen, Source: "https://example.com/"}}},
			},
			want: -1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := contentTypes.Compare(tt.args.x, tt.args.y); got != tt.want {
				t.Errorf("Compare() = %v, want %v", got, tt.want)
			}
		})
	}
}
