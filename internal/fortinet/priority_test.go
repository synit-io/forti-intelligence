package fortinet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/synit-io/forti-intelligence/internal/config"
)

func TestLaneServesInteractiveBeforeBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var lane requestLane
		checkOrder := func(wait time.Duration, wantFirst, wantSecond string) {
			t.Helper()
			if err := lane.acquire(t.Context()); err != nil {
				t.Fatal(err)
			}
			order := make(chan string, 2)
			background := WithBackgroundPriority(t.Context())
			go func() {
				_ = lane.acquire(background)
				order <- "background"
				lane.release()
			}()
			synctest.Wait()
			time.Sleep(wait)
			go func() {
				_ = lane.acquire(t.Context())
				order <- "interactive"
				lane.release()
			}()
			synctest.Wait()
			lane.release()
			if first, second := <-order, <-order; first != wantFirst || second != wantSecond {
				t.Fatalf("after %s, order = %s, %s; want %s, %s", wait, first, second, wantFirst, wantSecond)
			}
		}
		checkOrder(2*time.Second-time.Nanosecond, "interactive", "background")
		checkOrder(2*time.Second, "background", "interactive")

		// A waiter that gives up leaves the queue; the lane stays usable.
		if err := lane.acquire(t.Context()); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
		defer cancel()
		if err := lane.acquire(ctx); err == nil {
			t.Fatal("acquire on a busy lane must fail when its context ends")
		}
		lane.release()
		if err := lane.acquire(t.Context()); err != nil {
			t.Fatalf("lane unusable after abandoned waiter: %v", err)
		}
		lane.release()
	})
}

func TestRequestCounterCountsAppliance(t *testing.T) {
	client, err := NewFortiManager(apiKeyProfile("fmg", config.ProductFortiManager, "https://lab.invalid"))
	if err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		defer log.SetFlags(log.Flags())
		defer log.SetOutput(log.Writer())
		defer slog.SetDefault(slog.Default())
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))

		// Only the request at the documented five-second boundary should log a warning.
		const resource = "/pm/config/adom/test-adom-one/obj/webfilter/profile"
		ctx, stats := WithRequestStats(WithBackgroundPriority(t.Context()))
		for _, req := range []struct {
			path  string
			delay time.Duration
		}{
			{"/sys/status", 0},
			{"/sys/status", 5*time.Second - time.Nanosecond},
			{resource, 5 * time.Second},
		} {
			client.rpc.httpClient.Transport = priorityTransport(func(*http.Request) (*http.Response, error) {
				time.Sleep(req.delay)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"result":[{"data":[],"status":{"code":0}}]}`))}, nil
			})
			if _, err := client.Read(ctx, req.path, nil); err != nil {
				t.Fatal(err)
			}
		}
		if got := stats.Snapshot(); got.Requests != 3 || got.Slowest != 5*time.Second || got.SlowestResource != resource {
			t.Fatalf("request stats = %+v", got)
		}
		checkWarning := func(items int) {
			t.Helper()
			var warning struct {
				Level, Msg, Resource string
				Background           bool
				Items                int
			}
			if err := json.Unmarshal(logs.Bytes(), &warning); err != nil || warning.Level != "WARN" || warning.Msg != "slow Fortinet request" || warning.Resource != resource || !warning.Background || warning.Items != items {
				t.Fatalf("expected one slow background request warning for %d items, got %s", items, logs.Bytes())
			}
			logs.Reset()
		}
		checkWarning(1)

		client.rpc.httpClient.Transport = priorityTransport(func(r *http.Request) (*http.Response, error) {
			request, _ := decodeRPC(t, r)
			var results []map[string]any
			for _, param := range request["params"].([]any) {
				result := ok([]any{})
				result["url"] = param.(map[string]any)["url"]
				results = append(results, result)
			}
			var body bytes.Buffer
			if err := json.NewEncoder(&body).Encode(map[string]any{"result": results}); err != nil {
				return nil, err
			}
			time.Sleep(5 * time.Second)
			return &http.Response{StatusCode: 200, Body: io.NopCloser(&body)}, nil
		})
		if objects := client.ReadWebFilterObjects(ctx, "test-adom-one"); len(objects.Errors) != 0 {
			t.Fatal(objects.Errors)
		}
		checkWarning(6)
	})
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
