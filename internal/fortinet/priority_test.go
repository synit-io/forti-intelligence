package fortinet

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
)

func TestLaneServesInteractiveBeforeBackground(t *testing.T) {
	var lane requestLane
	if err := lane.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	order := make(chan string, 2)
	background := WithBackgroundPriority(context.Background())
	go func() {
		_ = lane.acquire(background)
		order <- "background"
		lane.release()
	}()
	time.Sleep(20 * time.Millisecond)
	go func() {
		_ = lane.acquire(context.Background())
		order <- "interactive"
		lane.release()
	}()
	time.Sleep(20 * time.Millisecond)
	lane.release()
	if first, second := <-order, <-order; first != "interactive" || second != "background" {
		t.Fatalf("order = %s, %s; want interactive first", first, second)
	}

	// A waiter that gives up leaves the queue; the lane stays usable.
	if err := lane.acquire(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := lane.acquire(ctx); err == nil {
		t.Fatal("acquire on a busy lane must fail when its context ends")
	}
	lane.release()
	if err := lane.acquire(context.Background()); err != nil {
		t.Fatalf("lane unusable after abandoned waiter: %v", err)
	}
	lane.release()
}

func TestRequestCounterCountsAppliance(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request, _ := decodeRPC(t, r)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": request["id"], "result": []any{map[string]any{"status": map[string]any{"code": 0}, "data": []any{}}}})
	}))
	defer server.Close()
	client, err := NewFortiManager(apiKeyProfile("fmg", config.ProductFortiManager, server.URL))
	if err != nil {
		t.Fatal(err)
	}
	ctx, stats := WithRequestStats(context.Background())
	for range 3 {
		if _, err := client.Read(ctx, "/sys/status", nil); err != nil {
			t.Fatal(err)
		}
	}
	if snapshot := stats.Snapshot(); snapshot.Requests != 3 || snapshot.SlowestResource != "/sys/status" {
		t.Fatalf("stats = %#v, want 3 requests with /sys/status as slowest resource", snapshot)
	}
}

type priorityTransport func(*http.Request) (*http.Response, error)

func (fn priorityTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestBackgroundAttemptYieldsToInteractiveRead(t *testing.T) {
	client, err := NewFortiManager(apiKeyProfile("fmg", config.ProductFortiManager, "https://lab.invalid"))
	if err != nil {
		t.Fatal(err)
	}
	// Advance the clock without sleeping through a real appliance timeout.
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var active, calls atomic.Int32
		client.rpc.httpClient.Transport = priorityTransport(func(r *http.Request) (*http.Response, error) {
			defer active.Add(-1)
			if active.Add(1) != 1 {
				t.Error("parallel requests on one profile")
			}
			if calls.Add(1) == 1 {
				if !IsBackground(r.Context()) {
					t.Error("first request lost background priority")
				}
				<-r.Context().Done()
				return nil, r.Context().Err()
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"result":[{"data":[],"status":{"code":0}}]}`))}, nil
		})
		done := make(chan error, 1)
		go func() { _, err := client.Read(WithBackgroundPriority(t.Context()), "/sys/status", nil); done <- err }()
		synctest.Wait()
		ctx, cancel := context.WithTimeout(t.Context(), 21*time.Second)
		defer cancel()
		if _, err := client.Read(ctx, "/sys/status", nil); err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != 20*time.Second || calls.Load() != 2 {
			t.Fatalf("interactive read ran after %s (%d calls)", elapsed, calls.Load())
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	})
}

func TestAbandonedLaneWaitRecordedWithoutWireRequest(t *testing.T) {
	client, err := NewFortiManager(apiKeyProfile("fmg", config.ProductFortiManager, "https://lab.invalid"))
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		if err := client.rpc.lane.acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
		defer client.rpc.lane.release()
		for _, held := range []bool{false, true} {
			ctx, stats := WithRequestStats(t.Context())
			ctx, cancel := context.WithCancel(ctx)
			go func() { time.Sleep(time.Second); cancel() }()
			if held {
				err = client.rpc.withLaneHeld(ctx, func(context.Context) error { return nil })
			} else {
				_, err = client.Read(ctx, "/sys/status", nil)
			}
			got := stats.Snapshot()
			if err == nil || got.LaneWait != time.Second || got.LaneFailures != 1 || got.Requests != 0 || got.Wire != 0 {
				t.Errorf("held=%t stats=%+v err=%v", held, got, err)
			}
		}
	})
}
