package ratelimit

import (
	"testing"
	"time"
)

func TestAllowRequestUsesBurstAndRefills(t *testing.T) {
	currentTime := time.Unix(100, 0)
	limiter := NewRequestRateLimiter(2, 2, testLimitOptions())
	limiter.currentTime = func() time.Time { return currentTime }

	for requestIndex := 0; requestIndex < 2; requestIndex++ {
		if allowed, _ := limiter.AllowRequest("client"); !allowed {
			t.Fatalf("request %d was unexpectedly denied", requestIndex+1)
		}
	}
	if allowed, waitDuration := limiter.AllowRequest("client"); allowed || waitDuration <= 0 {
		t.Fatalf("third request = (%v, %v), want denial with a wait", allowed, waitDuration)
	}

	currentTime = currentTime.Add(500 * time.Millisecond)
	if allowed, _ := limiter.AllowRequest("client"); !allowed {
		t.Fatal("request was denied after one token refilled")
	}
}

func TestClientsHaveIndependentBuckets(t *testing.T) {
	limiter := NewRequestRateLimiter(1, 1, testLimitOptions())
	if allowed, _ := limiter.AllowRequest("first"); !allowed {
		t.Fatal("first client was unexpectedly denied")
	}
	if allowed, _ := limiter.AllowRequest("second"); !allowed {
		t.Fatal("second client shared the first client's bucket")
	}
}

func testLimitOptions() LimitOptions {
	return LimitOptions{
		MaximumTrackedClients:       100,
		ClientInactivityLimit:       time.Minute,
		CleanupRequestCountInterval: 10,
	}
}
