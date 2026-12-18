package frontend

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewHandlerServesThemeAwareSolverMountPoint(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	response.Header().Set("X-Request-ID", "test-request-id")

	NewHandler().ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	if contentType := response.Header().Get("Content-Type"); contentType != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type = %q", contentType)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
	}
	contentSecurityPolicy := response.Header().Get("Content-Security-Policy")
	if contentSecurityPolicy == "" {
		t.Fatal("Content-Security-Policy header is missing")
	}
	if !strings.Contains(contentSecurityPolicy, "img-src 'self'") {
		t.Errorf("Content-Security-Policy = %q, want img-src 'self'", contentSecurityPolicy)
	}
	for _, expected := range []string{
		`rel="icon" type="image/x-icon" href="/assets/images/favicon.ico"`,
		`href="/assets/styles/style.css"`,
		`src="/assets/scripts/solver.js"`,
		`class="page-shell"`,
		`class="challenge-icon"`,
		`id="pow-status"`,
		`id="pow-console" role="log"`,
		`Request ID: <code>test-request-id</code> | <a href="https://github.com/marsh-github/POWProtect/" rel="noopener noreferrer">POWProtect</a>`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("page does not contain %q", expected)
		}
	}
}

func TestServeUpstreamErrorPageUsesSharedPageTheme(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()
	response.Header().Set("X-Request-ID", "test-request-id")

	ServeUpstreamErrorPage(response, request, http.StatusBadGateway)

	if response.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusBadGateway)
	}
	for _, expected := range []string{
		`class="page-shell"`,
		`class="page-content error-content"`,
		`class="challenge-icon"`,
		`<h1 class="error-code">502 Bad Gateway</h1>`,
		`502 Bad Gateway`,
		"We couldn't contact the upstream server",
		"Please try again in a few minutes.",
		`Request ID: <code>test-request-id</code> | <a href="https://github.com/marsh-github/POWProtect/" rel="noopener noreferrer">POWProtect</a>`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("page does not contain %q", expected)
		}
	}
	if strings.Contains(response.Body.String(), `id="pow-challenge"`) {
		t.Error("error page still contains the pow-challenge mount point")
	}
}

func TestNewHandlerAllowsHeadAndRejectsOtherMethods(t *testing.T) {
	handler := NewHandler()

	headResponse := httptest.NewRecorder()
	handler.ServeHTTP(headResponse, httptest.NewRequest(http.MethodHead, "/", nil))
	if headResponse.Code != http.StatusOK || headResponse.Body.Len() != 0 {
		t.Fatalf("HEAD response = status %d, body length %d; want 200 and empty body", headResponse.Code, headResponse.Body.Len())
	}

	postResponse := httptest.NewRecorder()
	handler.ServeHTTP(postResponse, httptest.NewRequest(http.MethodPost, "/", nil))
	if postResponse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST status = %d, want %d", postResponse.Code, http.StatusMethodNotAllowed)
	}
	if allow := postResponse.Header().Get("Allow"); allow != "GET, HEAD" {
		t.Fatalf("Allow = %q, want GET, HEAD", allow)
	}
}

func TestNewHandlerServesBrowserSolverAssets(t *testing.T) {
	handler := NewHandler()

	for _, testCase := range []struct {
		path         string
		contentType  string
		bodyContains string
	}{
		{path: "/assets/images/favicon.ico", contentType: "image/x-icon"},
		{path: "/assets/styles/style.css", contentType: "text/css; charset=utf-8", bodyContains: "background-color: #F5F4F0"},
		{path: "/assets/scripts/solver.js", contentType: "text/javascript; charset=utf-8"},
		{path: "/assets/scripts/solver-worker.js", contentType: "text/javascript; charset=utf-8"},
		{path: "/assets/scripts/wasm_exec.js", contentType: "text/javascript; charset=utf-8"},
		{path: "/assets/wasm/pow-solver.wasm", contentType: "application/wasm"},
		{path: "/favicon.ico", contentType: "image/x-icon"},
		{path: "/style.css", contentType: "text/css; charset=utf-8", bodyContains: "background-color: #F5F4F0"},
		{path: "/pow-solver.js", contentType: "text/javascript; charset=utf-8"},
		{path: "/pow-solver-worker.js", contentType: "text/javascript; charset=utf-8"},
		{path: "/pow.js", contentType: "text/javascript; charset=utf-8"},
		{path: "/wasm_exec.js", contentType: "text/javascript; charset=utf-8"},
		{path: "/pow-solver.wasm", contentType: "application/wasm"},
	} {
		t.Run(testCase.path, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, testCase.path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
			}
			if contentType := response.Header().Get("Content-Type"); contentType != testCase.contentType {
				t.Fatalf("Content-Type = %q, want %q", contentType, testCase.contentType)
			}
			if response.Body.Len() == 0 {
				t.Fatal("asset response body is empty")
			}
			if testCase.bodyContains != "" && !strings.Contains(response.Body.String(), testCase.bodyContains) {
				t.Errorf("asset body does not contain %q", testCase.bodyContains)
			}
		})
	}
}
