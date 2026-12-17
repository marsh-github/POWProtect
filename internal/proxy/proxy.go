package proxy

import (
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"

	"marsh-github/POWProtect/internal/challenge"
	"marsh-github/POWProtect/internal/config"
	"marsh-github/POWProtect/internal/firewall"
	"marsh-github/POWProtect/internal/frontend"
	"marsh-github/POWProtect/internal/ratelimit"
	"marsh-github/POWProtect/internal/tokens"
)

const minimumSigningSecretBytes = 32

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
		ReadHeaderTimeout: settings.ReadHeaderTimeout,
		ReadTimeout:       settings.ReadTimeout,
		IdleTimeout:       settings.IdleTimeout,
		MaxHeaderBytes:    settings.MaxHeaderBytes,
		TLSConfig:         transportSecurityConfiguration(settings.MinimumTLSVersion),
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
	if settings.ProtectionMode == "" {
		settings.ProtectionMode = config.ProtectionModeNormal
	}
	if settings.ProtectionMode != config.ProtectionModeNormal && settings.ProtectionMode != config.ProtectionModeAlwaysActive {
		return nil, fmt.Errorf("protection mode must be %q or %q", config.ProtectionModeNormal, config.ProtectionModeAlwaysActive)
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
			if requestID, ok := forwardRequest.In.Context().Value(requestIDContextKey{}).(string); ok {
				forwardRequest.Out.Header.Set(requestIDHeader, requestID)
			}
		},
		ModifyResponse: func(response *http.Response) error {
			requestID, _ := response.Request.Context().Value(requestIDContextKey{}).(string)
			response.Header.Set(requestIDHeader, requestID)
			return nil
		},
	}
	reverseProxy.ErrorHandler = func(responseWriter http.ResponseWriter, request *http.Request, proxyError error) {
		log.Printf("upstream request failed for %s: %v", request.URL.Path, proxyError)

		statusCode := http.StatusBadGateway
		var networkError net.Error
		if errors.As(proxyError, &networkError) && networkError.Timeout() {
			statusCode = http.StatusGatewayTimeout
		}

		frontend.ServeUpstreamErrorPage(responseWriter, request, statusCode)
	}

	limiter := ratelimit.NewRequestRateLimiter(settings.RequestsPerSecond, settings.BurstCapacity, ratelimit.LimitOptions{
		MaximumTrackedClients:       settings.MaximumTrackedClients,
		ClientInactivityLimit:       settings.ClientInactivityLimit,
		CleanupRequestCountInterval: settings.CleanupRequestCountInterval,
	})
	requestFirewall := firewall.NewRequestFirewall(
		settings.MaximumBodyBytes,
		settings.MaximumRequestTargetBytes,
		settings.MaximumRequestTargetDecodeDepth,
		settings.SuspiciousInputPattern,
	)
	challengeSecret := []byte(settings.ChallengeSigningSecret)
	if len(challengeSecret) == 0 {
		var secretError error
		challengeSecret, secretError = generateRandomSecret(minimumSigningSecretBytes)
		if secretError != nil {
			return nil, fmt.Errorf("generate challenge signing secret: %w", secretError)
		}
	}
	tokenSecret := []byte(settings.AuthorizationTokenSecret)
	if len(tokenSecret) == 0 {
		var secretError error
		tokenSecret, secretError = generateRandomSecret(minimumSigningSecretBytes)
		if secretError != nil {
			return nil, fmt.Errorf("generate authorization token signing secret: %w", secretError)
		}
	}
	challengeGenerator, challengeError := challenge.NewGenerator(challengeSecret, challenge.Parameters{
		SaltLength:  settings.ChallengeSaltLength,
		Difficulty:  settings.ChallengeDifficultyBits,
		HashLength:  uint32(settings.HashLength),
		TimeCost:    settings.ChallengeTimeCost,
		MemoryKiB:   settings.ChallengeMemoryKiB,
		Parallelism: settings.ChallengeParallelism,
		Lifetime:    settings.ChallengeLifetime,
	})
	if challengeError != nil {
		return nil, challengeError
	}
	tokenGenerator, tokenError := tokens.NewGenerator(tokenSecret, settings.AuthorizationTokenLifetime)
	if tokenError != nil {
		return nil, tokenError
	}
	protectedHandler := challenge.NewProtectedHandler(
		challengeGenerator,
		tokenGenerator,
		settings.AuthorizationCookieName,
		settings.VerificationMaximumBodyBytes,
	)
	return composeMiddleware(
		reverseProxy,
		identifyRequest,
		logRequest,
		enforceRateLimit(limiter),
		serveChallengeControlPlane(protectedHandler),
		func(next http.Handler) http.Handler {
			suspiciousHandler := http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
				if challenge.HasValidAuthorization(request, tokenGenerator, settings.AuthorizationCookieName) {
					next.ServeHTTP(responseWriter, request)
					return
				}
				request = resetForInterstitial(request)
				protectedHandler.ServeHTTP(responseWriter, request)
			})
			if settings.ProtectionMode == config.ProtectionModeAlwaysActive {
				return requestFirewall.MiddlewareWithAlwaysActiveHandler(next, suspiciousHandler)
			}
			return requestFirewall.MiddlewareWithSuspiciousHandler(next, suspiciousHandler)
		},
	), nil
}

func serveChallengeControlPlane(controlHandler http.Handler) handlerMiddleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(responseWriter http.ResponseWriter, request *http.Request) {
			if challenge.IsControlPath(request.URL.Path) {
				controlHandler.ServeHTTP(responseWriter, request)
				return
			}
			next.ServeHTTP(responseWriter, request)
		})
	}
}

func resetForInterstitial(request *http.Request) *http.Request {
	if request.Method == http.MethodGet || request.Method == http.MethodHead {
		return request
	}

	resetRequest := request.Clone(request.Context())
	resetRequest.Method = http.MethodGet
	resetRequest.Body = http.NoBody
	resetRequest.ContentLength = 0
	resetRequest.TransferEncoding = nil
	return resetRequest
}

func generateRandomSecret(secretLength int) ([]byte, error) {
	if secretLength < 1 {
		return nil, errors.New("minimum signing secret length must be positive")
	}
	secret := make([]byte, secretLength)
	if _, err := io.ReadFull(rand.Reader, secret); err != nil {
		return nil, err
	}
	return secret, nil
}

func hasValidUpstreamAddress(upstreamAddress *url.URL) bool {
	if upstreamAddress == nil {
		return false
	}
	return upstreamAddress.Host != "" && (upstreamAddress.Scheme == "http" || upstreamAddress.Scheme == "https") && upstreamAddress.User == nil && upstreamAddress.Fragment == ""
}

func hasValidLimits(settings config.ProxySettings) bool {
	return settings.RequestsPerSecond > 0 && !math.IsNaN(settings.RequestsPerSecond) && !math.IsInf(settings.RequestsPerSecond, 0) && settings.BurstCapacity >= 1 && settings.MaximumBodyBytes >= 1 && settings.MaximumRequestTargetBytes >= 1 && settings.MaximumRequestTargetDecodeDepth >= 0 && settings.SuspiciousInputPattern != nil && settings.MaximumTrackedClients >= 1 && settings.ClientInactivityLimit > 0 && settings.CleanupRequestCountInterval > 0 && settings.AuthorizationCookieName != "" && settings.VerificationMaximumBodyBytes > 0 && settings.HashLength > 0 && (settings.MinimumTLSVersion == tls.VersionTLS12 || settings.MinimumTLSVersion == tls.VersionTLS13)
}
