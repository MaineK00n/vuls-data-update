package notice

import "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/types/optional"

// The types follow NoticesAPISchemaV2 of the Ubuntu Security API
// (https://github.com/canonical/ubuntu-com-security-api/blob/main/webapp/schemas.py),
// and are meant to write a notice back as the API gave it.
//
// The API writes every field of a notice and of its releases, so which of them
// are pointers without omitzero, keeping null as null and "" as "", follows
// the columns upstream (models.Notice, models.Release): a nullable column is a
// pointer. A package of release_packages has no columns, being stored JSON, so
// its members follow the import schema every notice comes in through: name,
// version and is_source are required there, while its other members may be
// absent, null or set, so they are optional.Values tagged omitzero.

type response struct {
	Notices      []Notice `json:"notices"`
	Limit        int      `json:"limit"`
	Offset       int      `json:"offset"`
	TotalResults int      `json:"total_results"`
}

type Notice struct {
	Cves            []CVE                        `json:"cves"`
	CvesIds         []string                     `json:"cves_ids"`
	Description     *string                      `json:"description"`
	ID              string                       `json:"id"`
	Instructions    *string                      `json:"instructions"`
	IsHidden        bool                         `json:"is_hidden"`
	Published       *string                      `json:"published"`
	References      *[]string                    `json:"references"`
	RelatedNotices  []string                     `json:"related_notices"`
	ReleasePackages *map[string][]ReleasePackage `json:"release_packages"`
	Releases        []Release                    `json:"releases"`
	Summary         *string                      `json:"summary"`
	Title           *string                      `json:"title"`
	Type            string                       `json:"type"`
}

type CVE struct {
	ID         string   `json:"id"`
	NoticesIds []string `json:"notices_ids"`
}

type ReleasePackage struct {
	Channel     optional.Value[string] `json:"channel,omitzero"`
	Description optional.Value[string] `json:"description,omitzero"`
	IsSource    bool                   `json:"is_source"`
	IsVisible   optional.Value[bool]   `json:"is_visible,omitzero"`
	Name        string                 `json:"name"`
	PackageType optional.Value[string] `json:"package_type,omitzero"`
	Pocket      optional.Value[string] `json:"pocket,omitzero"`
	SourceLink  optional.Value[string] `json:"source_link,omitzero"`
	Version     string                 `json:"version"`
	VersionLink optional.Value[string] `json:"version_link,omitzero"`
}

type Release struct {
	Codename   string  `json:"codename"`
	SupportTag string  `json:"support_tag"`
	Version    *string `json:"version"`
}
