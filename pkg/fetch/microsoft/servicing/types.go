package servicing

// Article is one servicing article, as served.
//
// The series an article belongs to is its position in the tree, not a field:
// every article of a series is stored, so listing the directory reconstructs
// the membership that Microsoft renders as a sidebar on each page. Storing that
// sidebar as well would repeat one ~225-entry list across the ~300 articles of
// os/windows-11, and rewrite all of them each time a new update ships.
//
// Nothing is parsed out of Title. It is the only place several facts appear —
// "Preview", "Out-of-band", "(Monthly Rollup)", "(Security-only update)" name
// servicing tracks that supersede each other differently, and OS articles carry
// their build numbers there — but Microsoft writes it at least four ways, and
// the oldest .NET form has no date at all:
//
//	July 14, 2026—KB5101649 (OS Build 28000.2525)
//	July 14, 2026 — KB5101004 Cumulative Update for .NET Framework 3.5 ...
//	KB5022497 Cumulative Update for .NET Framework 3.5, 4.8.1 for Windows 11 ...
//	February 13, 2024 security update (KB5034769)
//
// Reading those apart belongs in extract, under golden tests, where a fifth
// spelling is handled by rerunning against origin/ rather than refetching. It
// also keeps articles that name no KB anywhere, such as "MS05-001:
// Vulnerability in HTML Help could allow code execution", from being dropped
// for want of a key.
type Article struct {
	// URL is the article's own canonical link, taken from the stored page rather
	// than from the request, so raw/ stays derivable from origin/ alone.
	URL   string `json:"url,omitempty"`
	Title string `json:"title"`

	// IndividualUpdates is the list an article introduces with "The following
	// articles contain additional information about this update as it relates
	// to individual product versions", one entry per item as served:
	//
	//	5137287 Description of the Cumulative Update for .NET Framework 3.5 and 4.8 for Windows Server 2022 (KB5137287)
	//
	// A .NET Framework update is one KB on its article and another for each
	// .NET version it installs: KB5139776 for Windows Server 2022 is KB5137287
	// for 3.5 and 4.8 and KB5137284 for 3.5 and 4.8.1. Since April 2026 it is
	// those that cvrf names as the fix, for Windows Server 2012, 2012 R2, 2019
	// and 2022 and Windows 10, versions 1809, 21H2 and 22H2, and this list is the
	// only record of the update they ship in: cvrf names no supersedence for
	// them, msuc has some of them as catalog entries of their own, superseding
	// nothing and superseded by nothing, and wsusscn2 bundles two updates under
	// KB5139776 and gives neither a KB number. 296 articles carry one, all of
	// them under dotnetframework.
	//
	// The entries are kept whole for the reason Title is: which KB an entry
	// names is read in extract.
	IndividualUpdates []string `json:"individual_updates,omitempty"`
}
