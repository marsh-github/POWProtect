package ratelimit

import (
	"math"
	"sync"
	"time"
)

type clientBucket struct {
	availableTokens float64
	lastRefillTime  time.Time
	lastSeenTime    time.Time
}

type RequestRateLimiter struct {
	mutex                       sync.Mutex
	clientBuckets               map[string]clientBucket
	requestsPerSecond           float64
	burstCapacity               float64
	requestCount                uint64
	currentTime                 func() time.Time
	maximumTrackedClients       int
	clientInactivityLimit       time.Duration
	cleanupRequestCountInterval uint64
}

func NewRequestRateLimiter(requestsPerSecond float64, burstCapacity int, limiterOptions LimitOptions) *RequestRateLimiter {
	return &RequestRateLimiter{
		clientBuckets:               make(map[string]clientBucket),
		requestsPerSecond:           requestsPerSecond,
		burstCapacity:               float64(burstCapacity),
		currentTime:                 time.Now,
		maximumTrackedClients:       limiterOptions.MaximumTrackedClients,
		clientInactivityLimit:       limiterOptions.ClientInactivityLimit,
		cleanupRequestCountInterval: limiterOptions.CleanupRequestCountInterval,
	}
}

type LimitOptions struct {
	MaximumTrackedClients       int
	ClientInactivityLimit       time.Duration
	CleanupRequestCountInterval uint64
}

func (limiter *RequestRateLimiter) AllowRequest(clientKey string) (bool, time.Duration) {
	currentTime := limiter.currentTime()
	limiter.mutex.Lock()
	defer limiter.mutex.Unlock()

	limiter.requestCount++
	if limiter.cleanupRequestCountInterval > 0 && limiter.requestCount%limiter.cleanupRequestCountInterval == 0 {
		limiter.removeExpiredClients(currentTime)
	}

	trackedBucket, bucketExists := limiter.clientBuckets[clientKey]
	if !bucketExists && len(limiter.clientBuckets) >= limiter.maximumTrackedClients {
		limiter.removeLeastRecentlySeenClient()
	}
	if !bucketExists {
		trackedBucket = clientBucket{availableTokens: limiter.burstCapacity, lastRefillTime: currentTime}
	}

	elapsedSeconds := currentTime.Sub(trackedBucket.lastRefillTime).Seconds()
	if elapsedSeconds > 0 {
		trackedBucket.availableTokens = math.Min(
			limiter.burstCapacity,
			trackedBucket.availableTokens+elapsedSeconds*limiter.requestsPerSecond,
		)
		trackedBucket.lastRefillTime = currentTime
	}
	trackedBucket.lastSeenTime = currentTime
	if trackedBucket.availableTokens >= 1 {
		trackedBucket.availableTokens--
		limiter.clientBuckets[clientKey] = trackedBucket
		return true, 0
	}

	limiter.clientBuckets[clientKey] = trackedBucket
	waitDuration := time.Duration(math.Ceil(
		(1 - trackedBucket.availableTokens) / limiter.requestsPerSecond * float64(time.Second),
	))
	return false, waitDuration
}

func (limiter *RequestRateLimiter) removeExpiredClients(currentTime time.Time) {
	for clientKey, clientBucket := range limiter.clientBuckets {
		if currentTime.Sub(clientBucket.lastSeenTime) > limiter.clientInactivityLimit {
			delete(limiter.clientBuckets, clientKey)
		}
	}
}

func (limiter *RequestRateLimiter) removeLeastRecentlySeenClient() {
	var leastRecentlySeenClientKey string
	var leastRecentlySeenTime time.Time
	for clientKey, clientBucket := range limiter.clientBuckets {
		if leastRecentlySeenClientKey == "" || clientBucket.lastSeenTime.Before(leastRecentlySeenTime) {
			leastRecentlySeenClientKey = clientKey
			leastRecentlySeenTime = clientBucket.lastSeenTime
		}
	}
	if leastRecentlySeenClientKey == "" {
		return
	}
	delete(limiter.clientBuckets, leastRecentlySeenClientKey)
}
