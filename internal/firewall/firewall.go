package firewall

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const maximumRequestTargetBytes = 8 << 10

var suspiciousInputPattern = regexp.MustCompile(`(?i)(<\s*script\b|javascript\s*:|on[a-z]+\s*=|\.\.[/\\]|%2e%2e|union\s+select|select\b.{0,80}\bfrom\b|(?:^|[\s'"])or\s+['"]?\d+['"]?\s*=\s*['"]?\d+|--(?:\s|$)|/\*|\b(?:sleep|benchmark)\s*\()`)

type RequestFirewall struct {
	maximumBodyBytes int64
}

func NewRequestFirewall(maximumBodyBytes int64) *RequestFirewall {
	return &RequestFirewall{maximumBodyBytes: maximumBodyBytes}
}

func (firewall *RequestFirewall) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		if !isAllowedMethod(request.Method) {
			http.Error(responseWriter, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if len(request.URL.RequestURI()) > maximumRequestTargetBytes {
			http.Error(responseWriter, "request target too large", http.StatusRequestURITooLong)
			return
		}
		if containsSuspiciousInput(requestTargetVariants(request)) {
			http.Error(responseWriter, "request blocked by WAF", http.StatusForbidden)
			return
		}

		statusCode, message := validateAndRestoreRequestBody(request, firewall.maximumBodyBytes)
		if statusCode != 0 {
			http.Error(responseWriter, message, statusCode)
			return
		}

		next.ServeHTTP(responseWriter, request)
	})
}

func isAllowedMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut,
		http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return true
	default:
		return false
	}
}

func requestTargetVariants(request *http.Request) string {
	target := request.URL.RequestURI()
	decoded := target
	for decodeAttempt := 0; decodeAttempt < 2; decodeAttempt++ {
		next, decodeError := url.QueryUnescape(decoded)
		if decodeError != nil || next == decoded {
			break
		}
		decoded = next
	}
	return target + "\n" + decoded
}

func validateAndRestoreRequestBody(request *http.Request, maximumBodyBytes int64) (int, string) {
	if request.Body == nil || request.Body == http.NoBody {
		return 0, ""
	}

	body, readError := io.ReadAll(io.LimitReader(request.Body, maximumBodyBytes+1))
	if readError != nil {
		return http.StatusBadRequest, "unable to read request body"
	}
	_ = request.Body.Close()
	if int64(len(body)) > maximumBodyBytes {
		return http.StatusRequestEntityTooLarge, "request body too large"
	}

	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	request.TransferEncoding = nil
	if isInspectableBody(request.Header.Get("Content-Type")) && containsSuspiciousInput(string(body)) {
		return http.StatusForbidden, "request blocked by WAF"
	}
	return 0, ""
}

func isInspectableBody(contentType string) bool {
	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	return strings.HasPrefix(mediaType, "text/") ||
		mediaType == "application/json" ||
		mediaType == "application/x-www-form-urlencoded" ||
		strings.HasSuffix(mediaType, "+json") ||
		strings.HasSuffix(mediaType, "+xml") ||
		mediaType == "application/xml"
}

func containsSuspiciousInput(input string) bool {
	return suspiciousInputPattern.MatchString(input)
}
