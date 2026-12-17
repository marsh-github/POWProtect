package proxy

import (
	"errors"
	"log"
	"math"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"marsh-github/POWProtect/internal/config"
	"marsh-github/POWProtect/internal/firewall"
	"marsh-github/POWProtect/internal/ratelimit"
)

func Start() error {
	settings, loadError := config.LoadProxySettings()
	if loadError != nil {
		return loadError
	}

	handler, handlerError := NewReverseProxyHandler(settings)
	if handlerError != nil {
		return handlerError
	}

	server := &http.Server{
		Addr:              settings.ListenAddress,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
		TLSConfig:         transportSecurityConfiguration(),
	}

	log.Printf("proxy listening on %s and forwarding to %s", settings.ListenAddress, settings.UpstreamAddress)
	if settings.CertificateFile != "" {
		return normalizeServerError(server.ListenAndServeTLS(settings.CertificateFile, settings.PrivateKeyFile))
	}
	return normalizeServerError(server.ListenAndServe())
}

func normalizeServerError(serverError error) error {
	if errors.Is(serverError, http.ErrServerClosed) {
		return nil
	}
	return serverError
}

func NewReverseProxyHandler(settings config.ProxySettings) (http.Handler, error) {
	if !hasValidUpstreamAddress(settings.UpstreamAddress) {
		return nil, errors.New("upstream URL must be an absolute http or https URL")
	}
	if !hasValidLimits(settings) {
		return nil, errors.New("rate limit and body limit values must be positive")
	}

	upstreamAddress := *settings.UpstreamAddress
	reverseProxy := &httputil.ReverseProxy{
		Rewrite: func(forwardRequest *httputil.ProxyRequest) {
			forwardRequest.Out.Header.Del("Forwarded")
			forwardRequest.Out.Header.Del("X-Real-IP")
			forwardRequest.SetURL(&upstreamAddress)
			forwardRequest.SetXForwarded()
		},
	}
	reverseProxy.ErrorHandler = func(responseWriter http.ResponseWriter, request *http.Request, proxyError error) {
		log.Printf("upstream request failed for %s: %v", request.URL.Path, proxyError)
		http.Error(responseWriter, "upstream unavailable", http.StatusBadGateway)
	}

	limiter := ratelimit.NewRequestRateLimiter(settings.RequestsPerSecond, settings.BurstCapacity)
	requestFirewall := firewall.NewRequestFirewall(settings.MaximumBodyBytes)
	return composeMiddleware(reverseProxy, logRequest, enforceRateLimit(limiter), requestFirewall.Middleware), nil
}

func hasValidUpstreamAddress(upstreamAddress *url.URL) bool {
	if upstreamAddress == nil {
		return false
	}
	return upstreamAddress.Host != "" && (upstreamAddress.Scheme == "http" || upstreamAddress.Scheme == "https") && upstreamAddress.User == nil && upstreamAddress.Fragment == ""
}

func hasValidLimits(settings config.ProxySettings) bool {
	return settings.RequestsPerSecond > 0 && !math.IsNaN(settings.RequestsPerSecond) && !math.IsInf(settings.RequestsPerSecond, 0) && settings.BurstCapacity >= 1 && settings.MaximumBodyBytes >= 1
}
