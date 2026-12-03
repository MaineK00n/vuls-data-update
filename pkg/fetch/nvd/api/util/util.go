package util

import (
	"bytes"
	"context"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/hashicorp/go-retryablehttp"
	"github.com/pkg/errors"
)

func CheckRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	shouldRetry, policyErr := retryablehttp.ErrorPropagatedRetryPolicy(ctx, resp, err)
	if shouldRetry {
		return shouldRetry, errors.Wrap(policyErr, "retry policy")
	}
	// The policy gives up, with an error, on an ended context and on an error
	// that no retry gets past, such as a certificate that does not verify.
	// The request has failed either way, and there may be no response to look
	// at: resp is nil for most of the latter, though a failed redirect check
	// still carries the last response.
	if policyErr != nil {
		return false, errors.Wrap(policyErr, "retry policy")
	}

	switch resp.StatusCode {
	case http.StatusOK:
		// The NVD API at times breaks off a response partway through its body:
		// with an unexpected EOF over HTTP/1.1, and with a stream error over
		// HTTP/2 ("stream error: stream ID 125; INTERNAL_ERROR; received from
		// peer"). Read the whole body in advance, so that retryablehttp retries
		// the request when reading it fails, however it fails. A request whose
		// context has ended is not retried all the same: retryablehttp stops on
		// the context before it tries again.
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return true, errors.Wrap(err, "read all response body")
		}

		_ = resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewBuffer(body))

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
