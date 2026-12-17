package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"marsh-github/POWProtect/internal/config"
	"marsh-github/POWProtect/internal/ratelimit"
	"marsh-github/POWProtect/internal/tokens"
)

const requestIDHeader = "X-Request-ID"

type requestIDContextKey struct{}

type handlerMiddleware func(http.Handler) http.Handler

func composeMiddleware(handler http.Handler, middlewares ...handlerMiddleware) http.Handler {
	for middlewareIndex := len(middlewares) - 1; middlewareIndex >= 0; middlewareIndex-- {
		handler = middlewares[middlewareIndex](handler)
	}
	return handler
}

func identifyRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		var idBytes [16]byte
		if _, err := rand.Read(idBytes[:]); err != nil {
			log.Printf("generate request ID failed: %v", err)
			http.Error(responseWriter, "unable to process request", http.StatusInternalServerError)
			return
		}

		requestID := hex.EncodeToString(idBytes[:])
		responseWriter.Header().Set(requestIDHeader, requestID)
		ctx := context.WithValue(request.Context(), requestIDContextKey{}, requestID)
		next.ServeHTTP(responseWriter, request.WithContext(ctx))
	})
}

func enforceRateLimit(limiter *ratelimit.RequestRateLimiter) handlerMiddleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			allowed, waitDuration := limiter.AllowRequest(clientAddress(request.RemoteAddr))
			if !allowed {
				retryAfterSeconds := int(waitDuration.Seconds())
				if waitDuration%time.Second != 0 {
					retryAfterSeconds++
				}
				responseWriter.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds))
				http.Error(responseWriter, "rate limit exceeded", http.StatusTooManyRequests)
				return
			}
			next.ServeHTTP(responseWriter, request)
		})
	}
}

func AuthorizationMiddleware(generator *tokens.Generator, next http.Handler) http.Handler {
	return enforceAuthorizationToken(generator, config.Cfg.AuthorizationCookieName)(next)
}

func enforceAuthorizationToken(generator *tokens.Generator, cookieName string) handlerMiddleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			encoded := bearerToken(request.Header.Get("Authorization"))
			if encoded == "" {
				if cookie, err := request.Cookie(cookieName); err == nil {
					encoded = cookie.Value
				}
			}
			if encoded == "" || generator == nil {
				http.Error(responseWriter, "authorization required", http.StatusUnauthorized)
				return
			}

			token, err := tokens.Decode(encoded)
			if err != nil || generator.Verify(token) != nil {
				http.Error(responseWriter, "invalid authorization token", http.StatusUnauthorized)
				return
			}
			if token.Subject != "" && token.Subject != clientAddress(request.RemoteAddr) {
				http.Error(responseWriter, "invalid authorization token", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(responseWriter, request)
		})
	}
}

func bearerToken(authorization string) string {
	const prefix = "Bearer "
	if len(authorization) < len(prefix) || !strings.EqualFold(authorization[:len(prefix)], prefix) {
		return ""
	}
	return strings.TrimSpace(authorization[len(prefix):])
}

func logRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		startTime := time.Now()
		recorder := &responseStatusRecorder{ResponseWriter: responseWriter, statusCode: http.StatusOK}
		next.ServeHTTP(recorder, request)
		requestID, _ := request.Context().Value(requestIDContextKey{}).(string)
		log.Printf("client=%s request_id=%s %s %s %d %s", clientAddress(request.RemoteAddr), requestID, request.Method, request.URL.Path, recorder.statusCode, time.Since(startTime).Round(time.Millisecond))
	})
}

type responseStatusRecorder struct {
	http.ResponseWriter
	statusCode    int
	headerWritten bool
}

func (recorder *responseStatusRecorder) WriteHeader(statusCode int) {
	if recorder.headerWritten {
		return
	}
	recorder.statusCode = statusCode
	recorder.headerWritten = true
	recorder.ResponseWriter.WriteHeader(statusCode)
}

func (recorder *responseStatusRecorder) Write(responseBody []byte) (int, error) {
	if !recorder.headerWritten {
		recorder.headerWritten = true
	}
	return recorder.ResponseWriter.Write(responseBody)
}

func (recorder *responseStatusRecorder) Flush() {
	if !recorder.headerWritten {
		recorder.headerWritten = true
	}
	flusher, supportsFlush := recorder.ResponseWriter.(http.Flusher)
	if !supportsFlush {
		return
	}
	flusher.Flush()
}

func (recorder *responseStatusRecorder) Unwrap() http.ResponseWriter {
	return recorder.ResponseWriter
}

func clientAddress(remoteAddress string) string {
	host, _, splitError := net.SplitHostPort(remoteAddress)
	if splitError != nil {
		return remoteAddress
	}
	return host
}
