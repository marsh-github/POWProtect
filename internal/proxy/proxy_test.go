package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"marsh-github/POWProtect/internal/config"
)

func TestReverseProxyHandlerProxiesAndAppliesMiddleware(t *testing.T) {
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		responseWriter.Header().Set("X-Upstream-Path", request.URL.RequestURI())
		responseWriter.Header().Set("X-Upstream-Forwarded-For", request.Header.Get("X-Forwarded-For"))
		responseWriter.Header().Set("X-Upstream-Forwarded", request.Header.Get("Forwarded"))
		responseWriter.Header().Set("X-Upstream-Real-IP", request.Header.Get("X-Real-IP"))
		responseWriter.WriteHeader(http.StatusNoContent)
	}))
	defer upstreamServer.Close()
	upstreamAddress, parseError := url.Parse(upstreamServer.URL)
	if parseError != nil {
		t.Fatal(parseError)
	}
	handler, handlerError := NewReverseProxyHandler(config.ProxySettings{
		UpstreamAddress:   upstreamAddress,
		RequestsPerSecond: 1,
		BurstCapacity:     1,
		MaximumBodyBytes:  1024,
	})
	if handlerError != nil {
		t.Fatalf("NewReverseProxyHandler() error = %v", handlerError)
	}

	request := httptest.NewRequest(http.MethodGet, "/health?ready=1", nil)
	request.RemoteAddr = "198.51.100.7:4321"
	request.Header.Set("X-Forwarded-For", "203.0.113.99")
	request.Header.Set("Forwarded", "for=203.0.113.99")
	request.Header.Set("X-Real-IP", "203.0.113.99")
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

	blocked := httptest.NewRequest(http.MethodGet, "/?q=%3Cscript%3E", nil)
	blocked.RemoteAddr = request.RemoteAddr
	blockedResponseRecorder := httptest.NewRecorder()
	handler.ServeHTTP(blockedResponseRecorder, blocked)
	if blockedResponseRecorder.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want rate-limit response %d", blockedResponseRecorder.Code, http.StatusTooManyRequests)
	}
}

func TestReverseProxyHandlerBlocksSuspiciousInputBeforeUpstream(t *testing.T) {
	upstreamCalled := false
	upstreamServer := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		upstreamCalled = true
	}))
	defer upstreamServer.Close()
	upstreamAddress, parseError := url.Parse(upstreamServer.URL)
	if parseError != nil {
		t.Fatal(parseError)
	}
	handler, handlerError := NewReverseProxyHandler(config.ProxySettings{
		UpstreamAddress:   upstreamAddress,
		RequestsPerSecond: 1,
		BurstCapacity:     2,
		MaximumBodyBytes:  1024,
	})
	if handlerError != nil {
		t.Fatalf("NewReverseProxyHandler() error = %v", handlerError)
	}

	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"q":"<script>alert(1)</script>"}`))
	request.Header.Set("Content-Type", "application/json")
	responseRecorder := httptest.NewRecorder()
	handler.ServeHTTP(responseRecorder, request)

	if responseRecorder.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", responseRecorder.Code, http.StatusForbidden)
	}
	if upstreamCalled {
		t.Fatal("upstream was called for a request blocked by the firewall")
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
	handler, handlerError := NewReverseProxyHandler(config.ProxySettings{
		UpstreamAddress:   upstreamAddress,
		RequestsPerSecond: 1,
		BurstCapacity:     2,
		MaximumBodyBytes:  1024,
	})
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
