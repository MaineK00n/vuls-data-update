package content

import (
	"cmp"
	"slices"
	"time"

	cweTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/cwe"
	exploitTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/exploit"
	kevTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/kev"
	referenceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/reference"
	remediationTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/remediation"
	severityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/severity"
	sightingTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/sighting"
)

type Content struct {
	ID          AdvisoryID                     `json:"id,omitempty"`
	Title       string                         `json:"title,omitempty"`
	Description string                         `json:"description,omitempty"`
	Severity    []severityTypes.Severity       `json:"severity,omitempty"`
	CWE         []cweTypes.CWE                 `json:"cwe,omitempty"`
	Mitigations []remediationTypes.Remediation `json:"mitigations,omitempty"`
	Workarounds []remediationTypes.Remediation `json:"workarounds,omitempty"`
	Exploit     []exploitTypes.Exploit         `json:"exploit,omitempty"`
	KEV         *kevTypes.KEV                  `json:"kev,omitempty"`
	Sighting    []sightingTypes.Sighting       `json:"sighting,omitempty"`
	References  []referenceTypes.Reference     `json:"references,omitempty"`
	Published   *time.Time                     `json:"published,omitempty"`
	Modified    *time.Time                     `json:"modified,omitempty"`
	Optional    map[string]any                 `json:"optional,omitempty"`
}

type AdvisoryID string

func (c *Content) Sort() {
	slices.SortFunc(c.Severity, severityTypes.Compare)

	for i := range c.CWE {
		(&c.CWE[i]).Sort()
	}
	slices.SortFunc(c.CWE, cweTypes.Compare)

	slices.SortFunc(c.Mitigations, remediationTypes.Compare)
	slices.SortFunc(c.Workarounds, remediationTypes.Compare)

	for i := range c.Exploit {
		(&c.Exploit[i]).Sort()
	}
	slices.SortFunc(c.Exploit, exploitTypes.Compare)

	if c.KEV != nil {
		c.KEV.Sort()
	}

	slices.SortFunc(c.Sighting, sightingTypes.Compare)

	slices.SortFunc(c.References, referenceTypes.Compare)
}

func Compare(x, y Content) int {
	return cmp.Or(
		cmp.Compare(x.ID, y.ID),
		cmp.Compare(x.Title, y.Title),
		cmp.Compare(x.Description, y.Description),
		slices.CompareFunc(x.Severity, y.Severity, severityTypes.Compare),
		slices.CompareFunc(x.CWE, y.CWE, cweTypes.Compare),
		slices.CompareFunc(x.Mitigations, y.Mitigations, remediationTypes.Compare),
		slices.CompareFunc(x.Workarounds, y.Workarounds, remediationTypes.Compare),
		slices.CompareFunc(x.Exploit, y.Exploit, exploitTypes.Compare),
		func() int {
			switch {
			case x.KEV == nil && y.KEV == nil:
				return 0
			case x.KEV == nil && y.KEV != nil:
				return -1
			case x.KEV != nil && y.KEV == nil:
				return +1
			default:
				return kevTypes.Compare(*x.KEV, *y.KEV)
			}
		}(),
		slices.CompareFunc(x.Sighting, y.Sighting, sightingTypes.Compare),
		slices.CompareFunc(x.References, y.References, referenceTypes.Compare),
		func() int {
			switch {
			case x.Published == nil && y.Published == nil:
				return 0
			case x.Published == nil && y.Published != nil:
				return -1
			case x.Published != nil && y.Published == nil:
				return +1
			default:
				return (*x.Published).Compare(*y.Published)
			}
		}(),
		func() int {
			switch {
			case x.Modified == nil && y.Modified == nil:
				return 0
			case x.Modified == nil && y.Modified != nil:
				return -1
			case x.Modified != nil && y.Modified == nil:
				return +1
			default:
				return (*x.Modified).Compare(*y.Modified)
			}
		}(),
	)
}
