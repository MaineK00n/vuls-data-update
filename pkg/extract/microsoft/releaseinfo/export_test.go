package releaseinfo

import (
	"time"

	microsoftkbTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/microsoftkb"
)

var (
	IsBaseline = isBaseline
	Release    = release
)

// Update is an update that a test builds.
type Update struct {
	KBID        string
	URL         string
	Page        string
	Release     string
	Major       int
	Revision    int
	Date        time.Time
	Letter      string
	Hotpatch    bool
	Baseline    bool
	UnknownType bool
	Raw         string
}

func (u Update) update() update {
	return update{kbID: u.KBID, url: u.URL, page: u.Page, release: u.Release, major: u.Major, revision: u.Revision, date: u.Date, letter: u.Letter, hotpatch: u.Hotpatch, baseline: u.Baseline, unknownType: u.UnknownType, raw: u.Raw}
}

// Chain is chain of us.
func Chain(us []Update) ([]microsoftkbTypes.KB, error) {
	vs := make([]update, 0, len(us))
	for _, u := range us {
		vs = append(vs, u.update())
	}
	return chain(vs)
}
