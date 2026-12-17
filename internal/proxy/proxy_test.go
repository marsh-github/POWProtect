package proxy

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"marsh-github/POWProtect/internal/config"
)

func TestReverseProxyHandlerProxiesAndAppliesMiddleware(t *testing.T) {
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		responseWriter.Header().Set("X-Upstream-Path", request.URL.RequestURI())
		responseWriter.Header().Set("X-Upstream-Forwarded-For", request.Header.Get("X-Forwarded-For"))
		responseWriter.Header().Set("X-Upstream-Forwarded", request.Header.Get("Forwarded"))
		responseWriter.Header().Set("X-Upstream-Real-IP", request.Header.Get("X-Real-IP"))
		responseWriter.Header().Set("X-Upstream-Request-ID", request.Header.Get(requestIDHeader))
		responseWriter.Header().Set(requestIDHeader, "upstream-supplied-id")
		responseWriter.WriteHeader(http.StatusNoContent)
	}))
	defer upstreamServer.Close()
	upstreamAddress, parseError := url.Parse(upstreamServer.URL)
	if parseError != nil {
		t.Fatal(parseError)
	}
	handler, handlerError := NewReverseProxyHandler(testProxySettings(upstreamAddress, 1, 1, 1024))
	if handlerError != nil {
		t.Fatalf("NewReverseProxyHandler() error = %v", handlerError)
	}

	request := httptest.NewRequest(http.MethodGet, "/health?ready=1", nil)
	request.RemoteAddr = "198.51.100.7:4321"
	request.Header.Set("X-Forwarded-For", "203.0.113.99")
	request.Header.Set("Forwarded", "for=203.0.113.99")
	request.Header.Set("X-Real-IP", "203.0.113.99")
	request.Header.Set(requestIDHeader, "client-supplied-id")
	responseRecorder := httptest.NewRecorder()
	handler.ServeHTTP(responseRecorder, request)

	if responseRecorder.Code != http.StatusNoContent {
		t.Fatalf("first status = %d, want %d", responseRecorder.Code, http.StatusNoContent)
	}
	if upstreamPath := responseRecorder.Header().Get("X-Upstream-Path"); upstreamPath != "/health?ready=1" {
		t.Fatalf("upstream path = %q", upstreamPath)
	}
	if forwardedAddress := responseRecorder.Header().Get("X-Upstream-Forwarded-For"); forwardedAddress != "198.51.100.7" {
		t.Fatalf("upstream X-Forwarded-For = %q; incoming spoofed value must not be trusted", forwardedAddress)
	}
	if forwardedHeader := responseRecorder.Header().Get("X-Upstream-Forwarded"); forwardedHeader != "" {
		t.Fatalf("upstream Forwarded = %q; incoming value must not be trusted", forwardedHeader)
	}
	if realAddressHeader := responseRecorder.Header().Get("X-Upstream-Real-IP"); realAddressHeader != "" {
		t.Fatalf("upstream X-Real-IP = %q; incoming value must not be trusted", realAddressHeader)
	}
	requestID := responseRecorder.Header().Get(requestIDHeader)
	if len(requestID) != 32 || requestID == "client-supplied-id" {
		t.Fatalf("response request ID = %q; want a generated 128-bit ID", requestID)
	}
	if upstreamRequestID := responseRecorder.Header().Get("X-Upstream-Request-ID"); upstreamRequestID != requestID {
		t.Fatalf("upstream request ID = %q, want %q", upstreamRequestID, requestID)
	}
	if responseRequestID := responseRecorder.Header().Get(requestIDHeader); responseRequestID != requestID {
		t.Fatalf("response request ID = %q, want generated ID %q", responseRequestID, requestID)
	}

	blocked := httptest.NewRequest(http.MethodGet, "/?q=%3Cscript%3E", nil)
	blocked.RemoteAddr = request.RemoteAddr
	blockedResponseRecorder := httptest.NewRecorder()
	handler.ServeHTTP(blockedResponseRecorder, blocked)
	if blockedResponseRecorder.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want rate-limit response %d", blockedResponseRecorder.Code, http.StatusTooManyRequests)
	}
}

func TestReverseProxyHandlerServesErrorPageWhenUpstreamIsUnavailable(t *testing.T) {
	upstreamServer := httptest.NewServer(http.NotFoundHandler())
	upstreamAddress, parseError := url.Parse(upstreamServer.URL)
	if parseError != nil {
		t.Fatal(parseError)
	}
	upstreamServer.Close()

	handler, handlerError := NewReverseProxyHandler(testProxySettings(upstreamAddress, 10, 10, 1024))
	if handlerError != nil {
		t.Fatalf("NewReverseProxyHandler() error = %v", handlerError)
	}

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/page", nil))

	if response.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusBadGateway)
	}
	if contentType := response.Header().Get("Content-Type"); contentType != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q, want text/html", contentType)
	}
	for _, expected := range []string{
		"This site is temporarily unavailable",
		"We couldn't reach the upstream server",
		"502 Bad Gateway",
		"Request ID: <code>",
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("error page does not contain %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), "connection refused") {
		t.Fatal("error page exposed upstream transport details")
	}
	if requestID := response.Header().Get(requestIDHeader); len(requestID) != 32 {
		t.Fatalf("response request ID = %q; want a generated 128-bit ID", requestID)
	}
}

func TestReverseProxyHandlerServesInterstitialForSuspiciousRequests(t *testing.T) {
	upstreamCalled := false
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		upstreamCalled = true
	}))
	defer upstreamServer.Close()
	upstreamAddress, parseError := url.Parse(upstreamServer.URL)
	if parseError != nil {
		t.Fatal(parseError)
	}
	handler, handlerError := NewReverseProxyHandler(testProxySettings(upstreamAddress, 1, 2, 1024))
	if handlerError != nil {
		t.Fatalf("NewReverseProxyHandler() error = %v", handlerError)
	}

	requests := []struct {
		name    string
		request *http.Request
	}{
		{
			name:    "suspicious target",
			request: httptest.NewRequest(http.MethodGet, "/?q=%3Cscript%3E", nil),
		},
		{
			name:    "suspicious body",
			request: httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"q":"<script>alert(1)</script>"}`)),
		},
	}
	requests[1].request.Header.Set("Content-Type", "application/json")

	for _, testCase := range requests {
		t.Run(testCase.name, func(t *testing.T) {
			responseRecorder := httptest.NewRecorder()
			handler.ServeHTTP(responseRecorder, testCase.request)

			if responseRecorder.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", responseRecorder.Code, http.StatusOK)
			}
			if contentType := responseRecorder.Header().Get("Content-Type"); contentType != "text/html; charset=utf-8" {
				t.Fatalf("Content-Type = %q", contentType)
			}
			if !strings.Contains(responseRecorder.Body.String(), `class="page-shell"`) {
				t.Fatal("response does not contain the interstitial mount point")
			}
			requestID := responseRecorder.Header().Get(requestIDHeader)
			if len(requestID) != 32 {
				t.Fatalf("response request ID = %q; want a generated 128-bit ID", requestID)
			}
			if !strings.Contains(responseRecorder.Body.String(), `Request ID: <code>`+requestID+`</code>`) {
				t.Fatalf("interstitial does not display response request ID %q", requestID)
			}
		})
	}

	if upstreamCalled {
		t.Fatal("upstream was called for a suspicious request")
	}
}

func TestReverseProxyHandlerChallengesEveryUnauthenticatedRequestInAlwaysActiveMode(t *testing.T) {
	upstreamCalled := false
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		upstreamCalled = true
	}))
	defer upstreamServer.Close()
	upstreamAddress, parseError := url.Parse(upstreamServer.URL)
	if parseError != nil {
		t.Fatal(parseError)
	}
	settings := testProxySettings(upstreamAddress, 100, 100, 1024)
	settings.ProtectionMode = config.ProtectionModeAlwaysActive
	handler, handlerError := NewReverseProxyHandler(settings)
	if handlerError != nil {
		t.Fatalf("NewReverseProxyHandler() error = %v", handlerError)
	}

	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/health", nil))

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want challenge response %d", response.Code, http.StatusOK)
	}
	if !strings.Contains(response.Body.String(), `class="page-shell"`) {
		t.Fatal("response does not contain the interstitial mount point")
	}
	if upstreamCalled {
		t.Fatal("upstream was called without proof-of-work authorization")
	}
}

func TestNewReverseProxyHandlerRejectsUnknownProtectionMode(t *testing.T) {
	upstreamAddress, parseError := url.Parse("http://backend.example")
	if parseError != nil {
		t.Fatal(parseError)
	}
	settings := testProxySettings(upstreamAddress, 1, 1, 1024)
	settings.ProtectionMode = "sometimes"

	if _, handlerError := NewReverseProxyHandler(settings); handlerError == nil {
		t.Fatal("NewReverseProxyHandler() accepted an unknown protection mode")
	}
}

func TestReverseProxyHandlerForwardsRequestBody(t *testing.T) {
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		body, readError := io.ReadAll(request.Body)
		if readError != nil {
			t.Errorf("read upstream body: %v", readError)
		}
		if string(body) != "normal payload" {
			t.Errorf("upstream body = %q", body)
		}
		responseWriter.WriteHeader(http.StatusNoContent)
	}))
	defer upstreamServer.Close()
	upstreamAddress, parseError := url.Parse(upstreamServer.URL)
	if parseError != nil {
		t.Fatal(parseError)
	}
	handler, handlerError := NewReverseProxyHandler(testProxySettings(upstreamAddress, 1, 2, 1024))
	if handlerError != nil {
		t.Fatalf("NewReverseProxyHandler() error = %v", handlerError)
	}

	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("normal payload"))
	request.Header.Set("Content-Type", "text/plain")
	responseRecorder := httptest.NewRecorder()
	handler.ServeHTTP(responseRecorder, request)

	if responseRecorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", responseRecorder.Code, http.StatusNoContent)
	}
}

func TestReverseProxyHandlerKeepsChallengeControlPlaneLocal(t *testing.T) {
	upstreamCalled := false
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		upstreamCalled = true
	}))
	defer upstreamServer.Close()
	upstreamAddress, parseError := url.Parse(upstreamServer.URL)
	if parseError != nil {
		t.Fatal(parseError)
	}
	handler, handlerError := NewReverseProxyHandler(testProxySettings(upstreamAddress, 100, 100, 1024))
	if handlerError != nil {
		t.Fatalf("NewReverseProxyHandler() error = %v", handlerError)
	}

	tests := []struct {
		method      string
		path        string
		contentType string
		body        io.Reader
		status      int
	}{
		{method: http.MethodGet, path: "/pow/challenge", status: http.StatusOK},
		{method: http.MethodGet, path: "/assets/styles/style.css", status: http.StatusOK},
		{method: http.MethodGet, path: "/style.css", status: http.StatusOK},
		{method: http.MethodPost, path: "/pow/verify", contentType: "application/json", body: strings.NewReader(`{}`), status: http.StatusBadRequest},
	}

	for _, testCase := range tests {
		t.Run(testCase.method+" "+testCase.path, func(t *testing.T) {
			request := httptest.NewRequest(testCase.method, testCase.path, testCase.body)
			if testCase.contentType != "" {
				request.Header.Set("Content-Type", testCase.contentType)
			}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != testCase.status {
				t.Fatalf("status = %d, want %d", response.Code, testCase.status)
			}
		})
	}

	if upstreamCalled {
		t.Fatal("challenge control-plane request reached the upstream")
	}
}

func testProxySettings(upstreamAddress *url.URL, requestsPerSecond float64, burstCapacity int, maximumBodyBytes int64) config.ProxySettings {
	config.Cfg = config.Config{
		HashLength:         32,
		MinimumSaltLength:  8,
		MaximumSaltLength:  1024,
		MaximumTimeCost:    10,
		MaximumMemoryKiB:   1 << 20,
		MaximumParallelism: 64,
	}
	return config.ProxySettings{
		ProtectionMode:                  config.ProtectionModeNormal,
		UpstreamAddress:                 upstreamAddress,
		MinimumTLSVersion:               tls.VersionTLS12,
		RequestsPerSecond:               requestsPerSecond,
		BurstCapacity:                   burstCapacity,
		MaximumBodyBytes:                maximumBodyBytes,
		MaximumRequestTargetBytes:       8192,
		MaximumRequestTargetDecodeDepth: 2,
		SuspiciousInputPattern:          regexp.MustCompile(`(?i)(<\s*script\b|\.\.[/\\]|union\s+select)`),
		MaximumTrackedClients:           100,
		ClientInactivityLimit:           time.Minute,
		CleanupRequestCountInterval:     128,
		HashLength:                      32,
		MinimumSaltLength:               8,
		MaximumSaltLength:               1024,
		MaximumTimeCost:                 10,
		MaximumMemoryKiB:                1 << 20,
		MaximumParallelism:              64,
		ChallengeSaltLength:             8,
		ChallengeDifficultyBits:         1,
		ChallengeTimeCost:               1,
		ChallengeMemoryKiB:              8,
		ChallengeParallelism:            1,
		ChallengeLifetime:               time.Minute,
		AuthorizationTokenLifetime:      10 * time.Minute,
		AuthorizationCookieName:         "pow_authorization",
		VerificationMaximumBodyBytes:    16384,
	}
}
