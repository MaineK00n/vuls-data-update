package kbuild

type releases struct {
	Releases     []Release `json:"releases"`
	LatestStable struct {
		Version string `json:"version"`
	} `json:"latest_stable"`
}

// Release is an entry of kernel.org's releases.json.
type Release struct {
	Moniker  string `json:"moniker,omitempty"`
	Version  string `json:"version"`
	IsEOL    *bool  `json:"iseol,omitempty"`
	Released struct {
		Timestamp int64  `json:"timestamp"`
		ISODate   string `json:"isodate"`
	} `json:"released,omitzero"`
	Source *string `json:"source,omitempty"`
	PGP    *string `json:"pgp,omitempty"`
	Patch  *struct {
		Full        *string `json:"full,omitempty"`
		Incremental *string `json:"incremental,omitempty"`
	} `json:"patch,omitempty"`
	Changelog *string `json:"changelog,omitempty"`
	GitWeb    *string `json:"gitweb,omitempty"`
	DiffView  *string `json:"diffview,omitempty"`
}
