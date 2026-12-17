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

func TestProtectedHandlerServesAssetsWithAuthorization(t *testing.T) {
	tokenGenerator, err := tokens.NewGenerator(make([]byte, minimumSecretLength), time.Minute)
	if err != nil {
		t.Fatalf("NewGenerator() token error = %v", err)
	}
	authorization, err := tokenGenerator.Generate("198.51.100.7")
	if err != nil {
		t.Fatalf("Generate() token error = %v", err)
	}
	encodedAuthorization, err := tokens.Encode(authorization)
	if err != nil {
		t.Fatalf("Encode() token error = %v", err)
	}
	handler := NewProtectedHandler(nil, tokenGenerator, "authorization", 16384)

	request := httptest.NewRequest(http.MethodGet, "/assets/styles/style.css", nil)
	request.RemoteAddr = "198.51.100.7:4321"
	request.AddCookie(&http.Cookie{Name: "authorization", Value: encodedAuthorization})
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("asset status = %d, want %d", response.Code, http.StatusOK)
	}
	if contentType := response.Header().Get("Content-Type"); contentType != "text/css; charset=utf-8" {
		t.Fatalf("asset Content-Type = %q, want text/css", contentType)
	}
	if !strings.Contains(response.Body.String(), "background-color: #F5F4F0") {
		t.Fatal("authorized stylesheet response does not contain CSS")
	}
}
