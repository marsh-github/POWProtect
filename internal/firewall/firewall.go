package firewall

import (
	"bytes"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type RequestFirewall struct {
	maximumBodyBytes                int64
	maximumRequestTargetBytes       int64
	maximumRequestTargetDecodeDepth int
	suspiciousInputPattern          *regexp.Regexp
}

func NewRequestFirewall(maximumBodyBytes int64, maximumRequestTargetBytes int64, maximumRequestTargetDecodeDepth int, suspiciousInputPattern *regexp.Regexp) *RequestFirewall {
	return &RequestFirewall{
		maximumBodyBytes:                maximumBodyBytes,
		maximumRequestTargetBytes:       maximumRequestTargetBytes,
		maximumRequestTargetDecodeDepth: maximumRequestTargetDecodeDepth,
		suspiciousInputPattern:          suspiciousInputPattern,
	}
}

func (firewall *RequestFirewall) Middleware(next http.Handler) http.Handler {
	return firewall.middleware(next, nil, false)
}

func (firewall *RequestFirewall) MiddlewareWithSuspiciousHandler(next, suspiciousHandler http.Handler) http.Handler {
	return firewall.middleware(next, suspiciousHandler, false)
}

func (firewall *RequestFirewall) MiddlewareWithAlwaysActiveHandler(next, suspiciousHandler http.Handler) http.Handler {
	return firewall.middleware(next, suspiciousHandler, true)
}

func (firewall *RequestFirewall) middleware(next, suspiciousHandler http.Handler, alwaysActive bool) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		if !isAllowedMethod(request.Method) {
			http.Error(responseWriter, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		if int64(len(request.URL.RequestURI())) > firewall.maximumRequestTargetBytes {
			http.Error(responseWriter, "request target too large", http.StatusRequestURITooLong)
			return
		}
		if !alwaysActive && firewall.containsSuspiciousInput(requestTargetVariants(request, firewall.maximumRequestTargetDecodeDepth)) {
			if suspiciousHandler != nil {
				suspiciousHandler.ServeHTTP(responseWriter, request)
				return
			}
			http.Error(responseWriter, "request blocked by WAF", http.StatusForbidden)
			return
		}

		statusCode, message, suspicious := firewall.validateAndRestoreRequestBody(request, firewall.maximumBodyBytes)
		if statusCode != 0 {
			http.Error(responseWriter, message, statusCode)
			return
		}
		if suspicious || alwaysActive {
			if suspiciousHandler != nil {
				suspiciousHandler.ServeHTTP(responseWriter, request)
				return
			}
			http.Error(responseWriter, "request blocked by WAF", http.StatusForbidden)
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

func requestTargetVariants(request *http.Request, maximumDecodeDepth int) string {
	target := request.URL.RequestURI()
	decoded := target
	for decodeAttempt := 0; decodeAttempt < maximumDecodeDepth; decodeAttempt++ {
		next, decodeError := url.QueryUnescape(decoded)
		if decodeError != nil || next == decoded {
			break
		}
		decoded = next
	}
	return target + "\n" + decoded
}

func (firewall *RequestFirewall) validateAndRestoreRequestBody(request *http.Request, maximumBodyBytes int64) (int, string, bool) {
	if request.Body == nil || request.Body == http.NoBody {
		return 0, "", false
	}

	body, readError := io.ReadAll(io.LimitReader(request.Body, maximumBodyBytes+1))
	if readError != nil {
		return http.StatusBadRequest, "unable to read request body", false
	}
	_ = request.Body.Close()
	if int64(len(body)) > maximumBodyBytes {
		return http.StatusRequestEntityTooLarge, "request body too large", false
	}

	request.Body = io.NopCloser(bytes.NewReader(body))
	request.ContentLength = int64(len(body))
	request.TransferEncoding = nil
	if isInspectableBody(request.Header.Get("Content-Type")) && firewall.containsSuspiciousInput(string(body)) {
		return 0, "", true
	}
	return 0, "", false
}

func isInspectableBody(contentType string) bool {
	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	return strings.HasPrefix(mediaType, "text/") || mediaType == "application/json" || mediaType == "application/x-www-form-urlencoded" || strings.HasSuffix(mediaType, "+json") || strings.HasSuffix(mediaType, "+xml") || mediaType == "application/xml"
}

func (firewall *RequestFirewall) containsSuspiciousInput(input string) bool {
	return firewall.suspiciousInputPattern.MatchString(input)
}
