package util

import (
	"context"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"

	utilhttp "github.com/MaineK00n/vuls-data-update/pkg/fetch/util/http"
)

// NewClient makes a client of the NVD API on hc with opts. Each body is read
// whole within its request (utilhttp.BufferBody, on hc), so that a body the
// API cuts off partway, which it now and then does, is asked for again;
// CheckRetry, which decides what else is retried, leaves the body to that, and
// Backoff decides how long to wait first. A nil hc stands for the default
// client, and opts must not set another with WithClientHTTPClient.
func NewClient(hc *http.Client, opts ...utilhttp.ClientOption) *utilhttp.Client {
	return utilhttp.NewClient(slices.Concat(opts, []utilhttp.ClientOption{utilhttp.WithClientHTTPClient(utilhttp.BufferBody(hc)), utilhttp.WithClientCheckRetry(CheckRetry), utilhttp.WithClientBackoff(Backoff)})...)
}

// CheckRetry retries what retryablehttp's ErrorPropagatedRetryPolicy retries,
// and a 408, and fails on any status but 200. It leaves the body alone: a
// client from NewClient reads it within the request, so a body cut off partway
// fails the request itself, and the policy retries that as it does any error
// of a request.
func CheckRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if shouldRetry, err := retryablehttp.ErrorPropagatedRetryPolicy(ctx, resp, err); shouldRetry {
		return shouldRetry, errors.Wrap(err, "retry policy")
	}

	switch resp.StatusCode {
	case http.StatusOK:
		return false, nil
	case http.StatusRequestTimeout: // NVD JSON API returns 408 infreqently.
		return true, errors.Errorf("unexpected HTTP status %s", resp.Status)
	default:
		return false, errors.Errorf("unexpected HTTP status %s", resp.Status)
	}
}

func Backoff(min, max time.Duration, attemptNum int, resp *http.Response) time.Duration {
	if resp != nil {
		switch resp.StatusCode {
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			if sleep, ok := parseRetryAfterHeader(resp.Header["Retry-After"]); ok {
				return sleep
			}
			return time.Second * 30
		}
	}

	mult := math.Pow(2, float64(attemptNum)) * float64(min)
	sleep := time.Duration(mult)
	if float64(sleep) != mult || sleep > max {
		sleep = max
	}
	return sleep
}

var timeNow = time.Now

func parseRetryAfterHeader(headers []string) (time.Duration, bool) {
	if len(headers) == 0 || headers[0] == "" {
		return 0, false
	}
	header := headers[0]
	// Retry-After: 120
	if sleep, err := strconv.ParseInt(header, 10, 64); err == nil {
		if sleep > 0 {
			return time.Second * time.Duration(sleep), true
		}
		return time.Second * 30, true
	}

	// Retry-After: Fri, 31 Dec 1999 23:59:59 GMT
	retryTime, err := time.Parse(time.RFC1123, header)
	if err != nil {
		return 0, false
	}
	if until := retryTime.Sub(timeNow()); until > 0 {
		return until, true
	}
	// date is in the past
	return 0, true
}

func FullURL(baseURL string, startIndex, resultsPerPage int, lastModStartDate, lastModEndDate *time.Time) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", errors.Wrapf(err, "parse base URL: %s", baseURL)
	}
	q := u.Query()
	q.Set("startIndex", strconv.Itoa(startIndex))
	q.Set("resultsPerPage", strconv.Itoa(resultsPerPage))
	if lastModStartDate != nil || lastModEndDate != nil {
		if lastModStartDate == nil || lastModEndDate == nil {
			return "", errors.New("Both lastModStartDate and lastModEndDate are required when either is present")
		}
		if (*lastModEndDate).Before(*lastModStartDate) {
			return "", errors.New("end date is before start date")
		}
		if (*lastModEndDate).Sub(*lastModStartDate) > 120*24*time.Hour {
			return "", errors.New("Date range cannot exceed 120 days")
		}
		q.Set("lastModStartDate", lastModStartDate.Format("2006-01-02T15:04:05.000-07:00"))
		q.Set("lastModEndDate", lastModEndDate.Format("2006-01-02T15:04:05.000-07:00"))
	}
	u.RawQuery = strings.ReplaceAll(q.Encode(), "%3A", ":")
	return u.String(), nil
}
