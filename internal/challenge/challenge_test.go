package challenge

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"marsh-github/POWProtect/internal/pow"
	"marsh-github/POWProtect/internal/tokens"
)

func TestProtectedHandlerBindsProofToRequestClient(t *testing.T) {
	challengeGenerator := newTestGenerator(t)
	tokenGenerator, err := tokens.NewGenerator(make([]byte, minimumSecretLength), time.Minute)
	if err != nil {
		t.Fatalf("NewGenerator() token error = %v", err)
	}
	handler := NewProtectedHandler(challengeGenerator, tokenGenerator, "authorization", 16384)

	challengeRequest := httptest.NewRequest(http.MethodGet, "/pow/challenge", nil)
	challengeRequest.RemoteAddr = "198.51.100.7:4321"
	challengeResponse := httptest.NewRecorder()
	handler.ServeHTTP(challengeResponse, challengeRequest)
	if challengeResponse.Code != http.StatusOK {
		t.Fatalf("challenge status = %d, want %d", challengeResponse.Code, http.StatusOK)
	}
	var issued Challenge
	if err := json.NewDecoder(challengeResponse.Body).Decode(&issued); err != nil {
		t.Fatalf("decode challenge: %v", err)
	}

	nonce, err := pow.Solve(t.Context(), issued.Challenge)
	if err != nil {
		t.Fatalf("Solve() error = %v", err)
	}
	body, err := json.Marshal(struct {
		Challenge Challenge `json:"challenge"`
		Nonce     string    `json:"nonce"`
	}{Challenge: issued, Nonce: strconv.FormatUint(nonce, 10)})
	if err != nil {
		t.Fatalf("marshal proof submission: %v", err)
	}

	for _, testCase := range []struct {
		name       string
		remoteAddr string
		wantStatus int
	}{
		{name: "different client", remoteAddr: "198.51.100.8:4321", wantStatus: http.StatusForbidden},
		{name: "issuing client", remoteAddr: "198.51.100.7:9876", wantStatus: http.StatusNoContent},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/pow/verify", strings.NewReader(string(body)))
			request.RemoteAddr = testCase.remoteAddr
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != testCase.wantStatus {
				t.Fatalf("verification status = %d, want %d", response.Code, testCase.wantStatus)
			}
			if testCase.wantStatus == http.StatusNoContent {
				cookies := response.Result().Cookies()
				if len(cookies) != 1 || !cookies[0].Secure {
					t.Fatalf("authorization cookie = %+v, want a Secure cookie", cookies)
				}
			}
		})
	}
}

func TestNewHandlerServesThemeAwareSolverMountPoint(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	response := httptest.NewRecorder()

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
		`rel="icon" type="image/x-icon" href="/favicon.ico"`,
		`href="/style.css"`,
		`id="pow-challenge"`,
		`class="challenge-icon"`,
		`id="pow-status"`,
		`id="pow-console" role="log"`,
	} {
		if !strings.Contains(response.Body.String(), expected) {
			t.Errorf("page does not contain %q", expected)
		}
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
