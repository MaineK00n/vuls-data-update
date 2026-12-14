package oras

import (
	"net/http"

	"github.com/pkg/errors"
	"oras.land/oras-go/v2/registry/remote/retry"
)

// Policy returns the retry policy of a client of NewHTTPClient, so that a test
// can ask it how long it waits without sleeping through the waits.
//
// This file is only compiled into the test binary, so it is not part of the
// production API.
func Policy(c *http.Client) (retry.Policy, error) {
	t, ok := c.Transport.(*transport)
	if !ok {
		return nil, errors.Errorf("unexpected transport type. expected: %T, actual: %T", &transport{}, c.Transport)
	}
	if t.retry.Policy == nil {
		return nil, errors.New("the transport has no policy of its own")
	}
	return t.retry.Policy(), nil
}
