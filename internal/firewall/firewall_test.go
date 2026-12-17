package firewall

import (
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestRequestFirewallBlocksSuspiciousTargets(t *testing.T) {
	testCases := []struct {
		name string
		path string
	}{
		{name: "script", path: "/search?q=%3Cscript%3E"},
		{name: "encoded traversal", path: "/files/%252e%252e%252fsecret"},
		{name: "sql injection", path: "/items?q=1%20UNION%20SELECT%20password"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			handler := testFirewall(1024).Middleware(http.HandlerFunc(func(responseWriter http.ResponseWriter, _ *http.Request) {
				responseWriter.WriteHeader(http.StatusNoContent)
			}))
			request := httptest.NewRequest(http.MethodGet, testCase.path, nil)
			responseRecorder := httptest.NewRecorder()

			handler.ServeHTTP(responseRecorder, request)

			if responseRecorder.Code != http.StatusForbidden {
				t.Fatalf("status = %d, want %d", responseRecorder.Code, http.StatusForbidden)
			}
		})
	}
}

func TestRequestFirewallRejectsOversizedBody(t *testing.T) {
	handler := testFirewall(4).Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler was called for an oversized body")
	}))
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("12345"))
	responseRecorder := httptest.NewRecorder()

	handler.ServeHTTP(responseRecorder, request)

	if responseRecorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want %d", responseRecorder.Code, http.StatusRequestEntityTooLarge)
	}
}

func TestRequestFirewallForwardsAllowedBodyUnchanged(t *testing.T) {
	const payload = `{"message":"ordinary content"}`
	handler := testFirewall(1024).Middleware(http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		body, readError := io.ReadAll(request.Body)
		if readError != nil {
			t.Errorf("read forwarded body: %v", readError)
		}
		if string(body) != payload {
			t.Errorf("forwarded body = %q, want %q", body, payload)
		}
		responseWriter.WriteHeader(http.StatusNoContent)
	}))
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(payload))
	request.Header.Set("Content-Type", "application/json")
	responseRecorder := httptest.NewRecorder()

	handler.ServeHTTP(responseRecorder, request)

	if responseRecorder.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", responseRecorder.Code, http.StatusNoContent)
	}
}

func TestRequestFirewallRejectsUnsupportedMethods(t *testing.T) {
	handler := testFirewall(1024).Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("next handler was called for an unsupported method")
	}))
	request := httptest.NewRequest(http.MethodTrace, "/", nil)
	responseRecorder := httptest.NewRecorder()

	handler.ServeHTTP(responseRecorder, request)

	if responseRecorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d, want %d", responseRecorder.Code, http.StatusMethodNotAllowed)
	}
}

func testFirewall(maximumBodyBytes int64) *RequestFirewall {
	pattern := regexp.MustCompile(`(?i)(<\s*script\b|\.\.[/\\]|union\s+select)`)
	return NewRequestFirewall(maximumBodyBytes, 8192, 2, pattern)
}
