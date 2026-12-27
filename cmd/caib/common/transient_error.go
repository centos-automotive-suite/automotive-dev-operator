package caibcommon

import (
	"errors"
	"io"
	"net"
	"net/http"

	buildapiclient "github.com/centos-automotive-suite/automotive-dev-operator/internal/buildapi/client"
)

// IsTransientError reports whether a failed Build API request may succeed when
// it is sent again.
func IsTransientError(err error) bool {
	if response, ok := errors.AsType[buildapiclient.HTTPError](err); ok {
		code := response.HTTPStatusCode()
		return code == 500 || code == 502 || code == 503 || code == 504 || code == http.StatusRequestTimeout || code == http.StatusTooManyRequests
	}
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF)
}
