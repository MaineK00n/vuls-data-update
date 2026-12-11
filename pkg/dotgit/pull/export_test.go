package pull

// Missing is missing, NotInRepository is notInRepository, and FullHash is
// fullHash. Some of what they do, such as how git fails on a repository it does
// not trust, what %+v prints of the error, or which names have the length of a
// SHA-256 hash, is hard to check through Pull.
//
// This file is only compiled into the test binary, so it is not part of the
// production API.
var (
	Missing         = missing
	NotInRepository = notInRepository
	FullHash        = fullHash
)
