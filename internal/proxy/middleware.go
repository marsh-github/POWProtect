package proxy

import (
	"log"
	"net"
	"net/http"
	"strconv"
	"time"

	"marsh-github/POWProtect/internal/ratelimit"
)

type handlerMiddleware func(http.Handler) http.Handler

func composeMiddleware(handler http.Handler, middlewares ...handlerMiddleware) http.Handler {
	for middlewareIndex := len(middlewares) - 1; middlewareIndex >= 0; middlewareIndex-- {
		handler = middlewares[middlewareIndex](handler)
	}
	return handler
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

func logRequest(next http.Handler) http.Handler {
	return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
		startTime := time.Now()
		recorder := &responseStatusRecorder{ResponseWriter: responseWriter, statusCode: http.StatusOK}
		next.ServeHTTP(recorder, request)
		log.Printf("%s %s %d %s", request.Method, request.URL.Path, recorder.statusCode, time.Since(startTime).Round(time.Millisecond))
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
