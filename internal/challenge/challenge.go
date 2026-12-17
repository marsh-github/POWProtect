package challenge

import (
	"embed"
	"encoding/json"
	"html"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"marsh-github/POWProtect/internal/tokens"
)

//go:embed client/*
var clientAssets embed.FS

func IsControlPath(path string) bool {
	switch path {
	case "/favicon.ico", "/wasm_exec.js", "/pow-solver.js", "/pow-solver-worker.js", "/pow.js", "/pow-solver.wasm", "/pow.wasm",
		"/style.css", "/challenge", "/pow/challenge", "/pow/verify":
		return true
	default:
		return false
	}
}

func NewHandler() http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/favicon.ico":
			serveClientAsset(responseWriter, request, "favicon.ico", "image/x-icon")
			return
		case "/wasm_exec.js":
			serveClientAsset(responseWriter, request, "wasm_exec.js", "text/javascript; charset=utf-8")
			return
		case "/pow-solver.js", "/pow.js":
			serveClientAsset(responseWriter, request, "solver.js", "text/javascript; charset=utf-8")
			return
		case "/pow-solver-worker.js":
			serveClientAsset(responseWriter, request, "solver-worker.js", "text/javascript; charset=utf-8")
			return
		case "/pow-solver.wasm", "/pow.wasm":
			serveClientAsset(responseWriter, request, "pow-solver.wasm", "application/wasm")
			return
		case "/style.css":
			serveClientAsset(responseWriter, request, "style.css", "text/css; charset=utf-8")
			return
		}

		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			responseWriter.Header().Set("Allow", "GET, HEAD")
			http.Error(responseWriter, "method not allowed", http.StatusMethodNotAllowed)
			return
		}

		responseWriter.Header().Set("Cache-Control", "no-store")
		responseWriter.Header().Set("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'; worker-src 'self' blob:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		serveClientAsset(responseWriter, request, "index.html", "text/html; charset=utf-8")
	})
}

func serveClientAsset(responseWriter http.ResponseWriter, request *http.Request, name string, contentType string) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		responseWriter.Header().Set("Allow", "GET, HEAD")
		http.Error(responseWriter, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	content, readError := clientAssets.ReadFile("client/" + name)
	if readError != nil {
		http.Error(responseWriter, "asset unavailable", http.StatusInternalServerError)
		return
	}
	if name == "index.html" {
		footer := ""
		if requestID := responseWriter.Header().Get("X-Request-ID"); requestID != "" {
			footer = `<footer id="request-id-footer">Request ID: <code>` + html.EscapeString(requestID) + `</code></footer>`
		}
		content = []byte(strings.Replace(string(content), "<!-- REQUEST_ID_FOOTER -->", footer, 1))
	}
	responseWriter.Header().Set("Cache-Control", "no-store")
	responseWriter.Header().Set("Content-Type", contentType)
	responseWriter.Header().Set("X-Content-Type-Options", "nosniff")
	responseWriter.WriteHeader(http.StatusOK)
	if request.Method == http.MethodGet {
		_, _ = responseWriter.Write(content)
	}
}

func NewProtectedHandler(challengeGenerator *Generator, tokenGenerator *tokens.Generator, cookieName string, maximumVerificationBodyBytes int64) http.Handler {
	page := NewHandler()
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/pow/verify" {
			serveVerification(responseWriter, request, challengeGenerator, tokenGenerator, cookieName, maximumVerificationBodyBytes)
			return
		}
		if request.URL.Path == "/challenge" || request.URL.Path == "/pow/challenge" {
			if request.Method != http.MethodGet {
				responseWriter.Header().Set("Allow", "GET")
				http.Error(responseWriter, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			currentChallenge, err := challengeGenerator.GenerateForClient(remoteHost(request.RemoteAddr))
			if err != nil {
				http.Error(responseWriter, "unable to issue challenge", http.StatusInternalServerError)
				return
			}
			responseWriter.Header().Set("Cache-Control", "no-store")
			responseWriter.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(responseWriter).Encode(currentChallenge)
			return
		}
		if isValidAuthorization(request, tokenGenerator, cookieName) {
			return
		}
		page.ServeHTTP(responseWriter, request)
	})
}

func serveVerification(responseWriter http.ResponseWriter, request *http.Request, challengeGenerator *Generator, tokenGenerator *tokens.Generator, cookieName string, maximumBodyBytes int64) {
	if request.Method != http.MethodPost {
		responseWriter.Header().Set("Allow", "POST")
		http.Error(responseWriter, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	request.Body = http.MaxBytesReader(responseWriter, request.Body, maximumBodyBytes)
	defer request.Body.Close()

	var submission struct {
		Challenge Challenge `json:"challenge"`
		Nonce     string    `json:"nonce"`
	}
	if err := json.NewDecoder(request.Body).Decode(&submission); err != nil {
		http.Error(responseWriter, "invalid verification submission", http.StatusBadRequest)
		return
	}
	nonce, err := strconv.ParseUint(submission.Nonce, 10, 64)
	if err != nil {
		http.Error(responseWriter, "invalid proof nonce", http.StatusBadRequest)
		return
	}
	valid, err := challengeGenerator.VerifySolutionForClient(submission.Challenge, nonce, remoteHost(request.RemoteAddr))
	if err != nil || !valid {
		http.Error(responseWriter, "invalid proof", http.StatusForbidden)
		return
	}
	authorization, err := tokenGenerator.Generate(remoteHost(request.RemoteAddr))
	if err != nil {
		http.Error(responseWriter, "unable to issue authorization token", http.StatusInternalServerError)
		return
	}
	encoded, err := tokens.Encode(authorization)
	if err != nil {
		http.Error(responseWriter, "unable to issue authorization token", http.StatusInternalServerError)
		return
	}
	http.SetCookie(responseWriter, &http.Cookie{
		Name:     cookieName,
		Value:    encoded,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(0, authorization.ExpiresAt),
	})
	responseWriter.Header().Set("Cache-Control", "no-store")
	responseWriter.WriteHeader(http.StatusNoContent)
}

func isValidAuthorization(request *http.Request, tokenGenerator *tokens.Generator, cookieName string) bool {
	if tokenGenerator == nil {
		return false
	}
	encoded := ""
	authorization := request.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(authorization) >= len(prefix) && strings.EqualFold(authorization[:len(prefix)], prefix) {
		encoded = strings.TrimSpace(authorization[len(prefix):])
	}
	if encoded == "" {
		if cookie, err := request.Cookie(cookieName); err == nil {
			encoded = cookie.Value
		}
	}
	if encoded == "" {
		return false
	}
	token, err := tokens.Decode(encoded)
	if err != nil || tokenGenerator.Verify(token) != nil {
		return false
	}
	return token.Subject == "" || token.Subject == remoteHost(request.RemoteAddr)
}

func HasValidAuthorization(request *http.Request, tokenGenerator *tokens.Generator, cookieName string) bool {
	return isValidAuthorization(request, tokenGenerator, cookieName)
}

func remoteHost(remoteAddress string) string {
	host, _, err := net.SplitHostPort(remoteAddress)
	if err == nil {
		return host
	}
	return remoteAddress
}
