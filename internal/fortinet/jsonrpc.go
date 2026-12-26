package fortinet

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/synit-io/forti-intelligence/internal/config"
)

const (
	defaultMaxResponseBytes = 32 << 20
	defaultHTTPTimeout      = 90 * time.Second
	// backgroundRequestTimeout bounds one background (inventory) request on
	// the wire, so an interactive call never waits longer than this for the
	// serial lane.
	backgroundRequestTimeout = 20 * time.Second
	// slowRequestThreshold logs requests that take longer than this.
	slowRequestThreshold = 5 * time.Second
)

type rpcClient struct {
	profile    config.ProfileConfig
	endpoint   string
	httpClient *http.Client
	requestID  atomic.Uint64

	sessionMu sync.RWMutex
	session   string
	loginMu   sync.Mutex
	// lane allows one in-flight JSON-RPC request per credential.
	// FortiManager answers overlapping requests of one API key or session
	// with spurious "code -11: No permission" results for random ADOMs, so
	// inventory, tools and background work all share this single lane;
	// interactive requests are served before background ones.
	lane             requestLane
	transientDenials atomic.Int64
	// policy is the allowlist every request must pass before it is sent;
	// it keeps the server read-only regardless of the account's rights.
	policy requestPolicy
}

type rpcResponse struct {
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error,omitempty"`
	Session json.RawMessage `json:"session,omitempty"`
}

type rpcError struct {
	Code    json.RawMessage `json:"code,omitempty"`
	Message string          `json:"message,omitempty"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func newRPCClient(profile config.ProfileConfig) (*rpcClient, error) {
	if err := profile.ValidateHeaders(); err != nil {
		return nil, err
	}
	endpoint, err := url.Parse(strings.TrimRight(profile.URL, "/"))
	if err != nil {
		return nil, fmt.Errorf("invalid %s URL", profile.Name)
	}
	if endpoint.Scheme == "" || endpoint.Host == "" {
		return nil, fmt.Errorf("profile %q URL must include scheme and host", profile.Name)
	}
	if endpoint.User != nil {
		return nil, fmt.Errorf("profile %q URL must not embed credentials; use profile authentication fields", profile.Name)
	}
	if endpoint.Scheme != "https" && !(endpoint.Scheme == "http" && profile.AllowInsecureHTTP) {
		return nil, fmt.Errorf("profile %q URL must use https; allow_insecure_http is only for controlled tests or labs", profile.Name)
	}
	if endpoint.Path == "" || endpoint.Path == "/" {
		endpoint.Path = "/jsonrpc"
	}
	httpClient, err := newTLSHTTPClient(profile.Name, profile.CAFile, profile.InsecureSkipVerify)
	if err != nil {
		return nil, err
	}
	return &rpcClient{
		profile:    profile,
		endpoint:   endpoint.String(),
		httpClient: httpClient,
	}, nil
}

// newTLSHTTPClient builds an HTTP client that trusts the system roots plus
// an optional CA file. insecureSkipVerify is only for lab appliances.
func newTLSHTTPClient(name, caFile string, insecureSkipVerify bool) (*http.Client, error) {
	rootCAs, err := x509.SystemCertPool()
	if err != nil || rootCAs == nil {
		rootCAs = x509.NewCertPool()
	}
	if caFile != "" {
		if err := config.AppendProfileCA(rootCAs, name, caFile); err != nil {
			return nil, err
		}
	}
	// The default transport brings dial, TLS handshake and idle-connection
	// timeouts; the session cache resumes TLS after an idle connection closed
	// instead of repeating the full handshake.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		RootCAs:            rootCAs,
		InsecureSkipVerify: insecureSkipVerify, // explicitly configured for lab/self-signed appliances
		ClientSessionCache: tls.NewLRUClientSessionCache(16),
	}
	// Deadlines come from the request context. A fixed client timeout would
	// cut calls short when server.request_timeout is longer than that value.
	return &http.Client{
		Transport: transport,
		// Appliance endpoints are configured explicitly. Never replay a login
		// password or session-bearing JSON body at a redirected URL, including
		// another path on the same origin. Returning the response lets the
		// existing HTTP error path report the original 3xx status.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// productName names the appliance in messages and hints.
func (c *rpcClient) productName() string {
	if c.profile.Product == config.ProductFortiAnalyzer {
		return "FortiAnalyzer"
	}
	return "FortiManager"
}

func (c *rpcClient) nextID() uint64 {
	return c.requestID.Add(1)
}

func (c *rpcClient) currentSession() string {
	c.sessionMu.RLock()
	defer c.sessionMu.RUnlock()
	return c.session
}

func (c *rpcClient) setSession(session string) {
	c.sessionMu.Lock()
	c.session = session
	c.sessionMu.Unlock()
}

func (c *rpcClient) clearSession() {
	c.setSession("")
}

func (c *rpcClient) invalidateSession(session string) {
	c.sessionMu.Lock()
	defer c.sessionMu.Unlock()
	if c.session == session {
		c.session = ""
	}
}

const (
	rpcRetryAttempts = 3
	rpcRetryBase     = 300 * time.Millisecond
	rpcRetryMaximum  = 2 * time.Second
)

// call sends one JSON-RPC request with bounded retries for transient
// transport failures. Session expiry is renewed once inside callOnce.
// permissionRecheckDelay separates a read that was denied from its single
// re-check. A denial that disappears on the re-check came from overlapping
// use of the same credential (for example a second server process).
var permissionRecheckDelay = 500 * time.Millisecond

func (c *rpcClient) call(ctx context.Context, method string, params []map[string]any) (any, error) {
	return c.callWith(ctx, method, params, true)
}

// callWith sends one request with transient-failure retries. When
// recheckPermission is set, a denied read is re-checked once after a short
// pause; batch verification passes false because its isolated re-read
// already is that re-check.
func (c *rpcClient) callWith(ctx context.Context, method string, params []map[string]any, recheckPermission bool) (any, error) {
	var lastErr error
	permissionRechecked := !recheckPermission
	for attempt := 1; attempt <= rpcRetryAttempts; attempt++ {
		result, err := c.callOnce(ctx, method, params)
		if err == nil {
			return result, nil
		}
		if method == "get" && !permissionRechecked && ctx.Err() == nil && DescribeError(err).Kind == ErrorKindPermission {
			permissionRechecked = true
			result, recheckErr := c.recheckDenied(ctx, method, params)
			if recheckErr == nil {
				c.transientDenials.Add(1)
				return result, nil
			}
			if ctx.Err() != nil {
				return nil, err
			}
			if info := DescribeError(recheckErr); info.Kind == ErrorKindPermission {
				if info.Code != -11 {
					return nil, errorWithHint(recheckErr, "This read was denied twice. Check the endpoint, account permissions and ADOM assignment.")
				}
				return nil, errorWithHint(recheckErr, c.productName()+" denied this read twice. It answers code -11 when the API account lacks read permission or ADOM assignment for the resource, and also when the API key is not valid for that administrator (regenerated or a different key) or the administrator's trusted hosts exclude this server. Check the account in the profile; retrying will not change a persistent denial.")
			}
			// The re-check failed for another reason (for example the
			// appliance became unavailable): treat it like any other attempt.
			err = recheckErr
		}
		lastErr = err
		if attempt == rpcRetryAttempts || ctx.Err() != nil || !retryableRPC(method, err) {
			return nil, withReadAttempts(err, attempt)
		}
		if waitErr := waitRPCRetry(ctx, attempt); waitErr != nil {
			return nil, withReadAttempts(err, attempt)
		}
		recordRetry(ctx)
	}
	return nil, lastErr
}

// recheckDenied repeats a denied read once after a short pause. The lane is
// held for the pause and the re-read, so no request for another ADOM can run
// in between and cause a second spurious denial.
func (c *rpcClient) recheckDenied(ctx context.Context, method string, params []map[string]any) (any, error) {
	var result any
	err := c.withLaneHeld(ctx, func(ctx context.Context) error {
		if err := sleepContext(ctx, permissionRecheckDelay); err != nil {
			return err
		}
		var callErr error
		result, callErr = c.callOnce(ctx, method, params)
		return callErr
	})
	return result, err
}

// withLaneHeld runs fn while this client holds its request lane. Requests
// that fn makes with the context it receives reuse the held lane, so a short
// sequence of reads (a denied read's re-check, or an ADOM alignment read and
// the re-read it prepares) cannot be interleaved with other requests.
func (c *rpcClient) withLaneHeld(ctx context.Context, fn func(context.Context) error) error {
	if laneHeldBy(ctx, c) {
		return fn(ctx)
	}
	started := time.Now()
	if err := c.lane.acquire(ctx); err != nil {
		return c.laneWaitError(err, "")
	}
	recordLaneWait(ctx, time.Since(started))
	defer c.lane.release()
	return fn(context.WithValue(ctx, laneHolderKey{}, c))
}

// laneWaitError describes a request that never started because the caller's
// deadline ended while it waited for the serial lane.
func (c *rpcClient) laneWaitError(err error, resource string) error {
	info := classifyError(0, 0, err.Error(), err)
	info.Message = fmt.Sprintf("%s request did not start: it was still waiting for this account's request lane (%v)", c.profile.Name, err)
	info.Resource = resource
	if info.Kind == ErrorKindTimeout {
		info.Hint = "The request never reached the " + c.productName() + ": other requests of this account (a slow FortiGate proxy call, a large read or a running inventory refresh) held the serial request lane until the deadline. Retry shortly or narrow the query; the appliance itself was not asked."
	}
	return newRPCFailure(info, err)
}

func sleepContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TransientDenials counts reads that FortiManager denied once and allowed
// on the re-check.
func (c *rpcClient) TransientDenials() int64 {
	return c.transientDenials.Load()
}

// retryableRPC limits retries to failures that are safe to repeat. Reads
// (get) and read-oriented exec calls retry on timeouts, unavailability and
// rate limiting. Task-creating methods such as add only retry when no
// response was received at all, so FortiAnalyzer does not get duplicate
// search tasks.
func retryableRPC(method string, err error) bool {
	info := DescribeError(err)
	if !info.Retryable {
		return false
	}
	switch info.Kind {
	case ErrorKindTimeout, ErrorKindUnavailable, ErrorKindRateLimited:
	default:
		return false
	}
	switch method {
	case "get":
		return true
	case "exec":
		// Proxied reads are safe to repeat, but only when the appliance did
		// not answer: a FortiGate that FortiManager reported offline or
		// unreachable stays so, and a timed-out proxy call already waited on
		// the FortiGate.
		if info.Kind == ErrorKindRateLimited {
			return true
		}
		return info.Kind == ErrorKindUnavailable && info.Code == 0 && info.FortiGateStatus == 0
	default:
		// Task-creating methods (the FortiAnalyzer search add) retry only when
		// the request provably never left this server; after a reset or EOF
		// the appliance may already have created the task.
		return requestNotSent(err)
	}
}

// requestNotSent reports transport failures that happen before a request
// reaches the appliance (DNS failure, refused connection), after which a
// retry cannot duplicate work.
func requestNotSent(err error) bool {
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return true
	}
	var opErr *net.OpError
	return errors.As(err, &opErr) && opErr.Op == "dial"
}

func waitRPCRetry(ctx context.Context, attempt int) error {
	delay := min(rpcRetryBase*time.Duration(1<<(attempt-1)), rpcRetryMaximum)
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= delay {
		return context.DeadlineExceeded
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *rpcClient) callOnce(ctx context.Context, method string, params []map[string]any) (any, error) {
	for attempt := range 2 {
		if c.profile.APIKey == "" && c.currentSession() == "" {
			if err := c.ensureSession(ctx); err != nil {
				return nil, err
			}
		}

		session := c.currentSession()
		result, err := c.post(ctx, method, params, session)
		if err == nil {
			return result, nil
		}
		if attempt == 0 && c.profile.APIKey == "" && isSessionError(err) {
			c.invalidateSession(session)
			continue
		}
		return nil, err
	}
	return nil, errors.New("unreachable JSON-RPC retry state")
}

func (c *rpcClient) ensureSession(ctx context.Context) error {
	// The login is a request like any other: it takes the serial lane before
	// loginMu (the only order used anywhere) so it cannot interleave with an
	// in-flight read of the same credential and be answered with a spurious
	// code -11.
	return c.withLaneHeld(ctx, func(ctx context.Context) error {
		c.loginMu.Lock()
		defer c.loginMu.Unlock()
		if c.currentSession() != "" {
			return nil
		}
		if c.profile.Username == "" || c.profile.Password == "" {
			return fmt.Errorf("profile %q has no usable username/password", c.profile.Name)
		}
		loginResult, loginErr := c.post(ctx, "exec", []map[string]any{{
			"url": "/sys/login/user",
			"data": map[string]any{
				"user":   c.profile.Username,
				"passwd": c.profile.Password,
			},
		}}, "")
		if loginErr != nil {
			return fmt.Errorf("%s login: %w", c.profile.Name, loginErr)
		}
		// Publish the token while still holding the login lock and lane.
		// Appliances may return it in the envelope or in the result.
		session := sessionFromResult(loginResult)
		if session == "" {
			return fmt.Errorf("%s login succeeded without a session token", c.profile.Name)
		}
		c.setSession(session)
		return nil
	})
}

func (c *rpcClient) post(ctx context.Context, method string, params []map[string]any, session string) (any, error) {
	response, err := c.postResponse(ctx, method, params, session)
	if err != nil {
		return nil, err
	}
	if len(response.Result) == 0 || string(response.Result) == "null" {
		if method == "exec" && hasLoginParam(params) && stringValue(response.Session) != "" {
			return map[string]any{"session": stringValue(response.Session)}, nil
		}
		if method == "exec" && firstRPCResource(params) == "/sys/logout" {
			return nil, nil
		}
		return nil, invalidResponse(firstRPCResource(params), "JSON-RPC response has no result")
	}
	result, err := decodeRPCValue(response.Result)
	if err != nil {
		return nil, newRPCFailure(ErrorInfo{
			Kind:    ErrorKindResponse,
			Message: fmt.Sprintf("decode %s JSON-RPC result: %v", c.profile.Name, err),
			Hint:    c.productName() + " returned a response that the client could not decode.",
		}, err)
	}
	proxied := strings.TrimPrefix(firstRPCResource(params), "/") == "sys/proxy/json"
	if err := statusError(result, proxied); err != nil {
		err = errorWithRequest(err, method, firstRPCResource(params))
		return nil, fmt.Errorf("%s API result: %w", c.profile.Name, err)
	}
	if response.Session != nil {
		if session := stringValue(response.Session); session != "" {
			// Login callers receive this through the returned value below.
			if method == "exec" && hasLoginParam(params) {
				result = map[string]any{"result": result, "session": session}
			}
		}
	}
	if !hasLoginParam(params) {
		// A permitted read can still carry credentials; the login answer is
		// the only one that must keep them.
		result = redactSecrets(result)
	}
	return result, nil
}

type rpcBatchItem struct {
	Value any
	Err   error
}

// Envelope failures and transient item failures share one attempt budget.
// Keep successful siblings in place when only part of a GET needs a retry.
func (c *rpcClient) callBatch(ctx context.Context, method string, params []map[string]any) ([]rpcBatchItem, error) {
	var results []rpcBatchItem
	var pending []int
	batch := params
	for attempt := 1; ; attempt++ {
		items, err := c.callBatchOnce(ctx, method, batch)
		if err != nil {
			err = withReadAttempts(err, attempt)
			// Let the caller split a timed-out envelope into separate reads.
			if !retryableRPC(method, err) || len(batch) > 1 && DescribeError(err).Kind == ErrorKindTimeout || attempt >= rpcRetryAttempts || ctx.Err() != nil {
				if results == nil {
					return items, err
				}
				for _, index := range pending {
					results[index].Err = err
				}
				return results, nil
			}
		} else {
			for i := range items {
				items[i].Err = withReadAttempts(items[i].Err, attempt)
			}
			if results == nil {
				results = items
			} else {
				for i, index := range pending {
					results[index] = items[i]
				}
			}
			if method != "get" || attempt >= rpcRetryAttempts || ctx.Err() != nil {
				return results, nil
			}
			pending = pending[:0]
			for i, item := range results {
				if item.Err != nil && retryableRPC(method, item.Err) {
					pending = append(pending, i)
				}
			}
			if len(pending) == 0 {
				return results, nil
			}
			batch = make([]map[string]any, 0, len(pending))
			for _, index := range pending {
				batch = append(batch, params[index])
			}
		}
		if waitRPCRetry(ctx, attempt) != nil {
			if results != nil {
				return results, nil
			}
			return items, err
		}
		recordRetry(ctx)
	}
}

func (c *rpcClient) callBatchOnce(ctx context.Context, method string, params []map[string]any) ([]rpcBatchItem, error) {
	if c.profile.APIKey == "" && c.currentSession() == "" {
		if err := c.ensureSession(ctx); err != nil {
			return nil, err
		}
	}
	session := c.currentSession()
	items, err := c.postBatch(ctx, method, params, session)
	if c.profile.APIKey != "" {
		return items, err
	}
	renewAndRetry := func(batch []map[string]any) ([]rpcBatchItem, error) {
		c.invalidateSession(session)
		if err := c.ensureSession(ctx); err != nil {
			return nil, err
		}
		return c.postBatch(ctx, method, batch, c.currentSession())
	}
	if isSessionError(err) {
		return renewAndRetry(params)
	}
	if err != nil || method != "get" {
		return items, err
	}

	// A session can expire partway through a batch. Keep the other results
	// even if login or the replacement request fails.
	var pending []int
	var batch []map[string]any
	for i, item := range items {
		if isSessionError(item.Err) {
			pending = append(pending, i)
			batch = append(batch, params[i])
		}
	}
	if len(pending) == 0 {
		return items, nil
	}
	retried, err := renewAndRetry(batch)
	if len(pending) == len(items) {
		return retried, err
	}
	for i, index := range pending {
		if err != nil {
			items[index].Err = err
		} else {
			items[index] = retried[i]
		}
	}
	return items, nil
}

func (c *rpcClient) postBatch(ctx context.Context, method string, params []map[string]any, session string) ([]rpcBatchItem, error) {
	response, err := c.postResponse(ctx, method, params, session)
	if err != nil {
		return nil, err
	}
	var rawResults []json.RawMessage
	if len(response.Result) == 0 || string(response.Result) == "null" {
		return nil, invalidResponse(firstRPCResource(params), "JSON-RPC batch returned no result items")
	}
	if err := json.Unmarshal(response.Result, &rawResults); err != nil {
		return nil, newRPCFailure(ErrorInfo{
			Kind:    ErrorKindResponse,
			Message: fmt.Sprintf("decode %s JSON-RPC batch result: %v", c.profile.Name, err),
			Hint:    c.productName() + " returned a batch response that the client could not decode.",
		}, err)
	}
	items := make([]rpcBatchItem, len(params))
	seen := make([]bool, len(params))
	for position, raw := range rawResults {
		index := position
		var envelope struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil || string(raw) == "null" {
			return nil, invalidResponse(firstRPCResource(params), "Malformed JSON-RPC batch item")
		}
		if envelope.URL != "" {
			index = -1
			for candidate, param := range params {
				if param["url"] == envelope.URL && !seen[candidate] {
					index = candidate
					break
				}
			}
		}
		if index < 0 || index >= len(params) || seen[index] || (envelope.URL == "" && len(rawResults) != len(params)) {
			return nil, newRPCFailure(ErrorInfo{Kind: ErrorKindResponse, Message: "JSON-RPC batch response cannot be matched uniquely to requested resources", Resource: firstRPCResource(params)}, nil)
		}
		seen[index] = true
		value, err := decodeRPCValue(raw)
		if err != nil {
			items[index].Err = newRPCFailure(ErrorInfo{
				Kind:    ErrorKindResponse,
				Message: fmt.Sprintf("decode %s JSON-RPC batch item %d: %v", c.profile.Name, index, err),
				Hint:    c.productName() + " returned a batch item that the client could not decode.",
			}, err)
			continue
		}
		if itemErr := resultStatusError(value); itemErr != nil {
			if index < len(params) {
				itemErr = errorWithRequest(itemErr, method, firstRPCResource([]map[string]any{params[index]}))
			}
			items[index].Err = fmt.Errorf("%s API result: %w", c.profile.Name, itemErr)
			continue
		}
		items[index].Value = redactSecrets(value)
	}
	for index := range items {
		if !seen[index] {
			items[index].Err = newRPCFailure(ErrorInfo{Kind: ErrorKindResponse, Message: "JSON-RPC batch returned no result for requested resource", Resource: firstRPCResource(params[index : index+1])}, nil)
		}
	}
	return items, nil
}

func (c *rpcClient) postResponse(ctx context.Context, method string, params []map[string]any, session string) (rpcResponse, error) {
	if err := c.policy.check(method, params); err != nil {
		// The request never left the server; errPolicyBlocked keeps
		// isSessionError from treating the rejection as an expired session.
		return rpcResponse{}, newRPCFailure(ErrorInfo{
			Kind:     ErrorKindInvalid,
			Message:  fmt.Sprintf("%s request blocked by the MCP server before sending", c.profile.Name),
			Resource: firstRPCResource(params),
			Hint:     "The server only sends read requests, FortiAnalyzer log search tasks, and the FortiGuard rating lookup; this request is outside that boundary.",
		}, errPolicyBlocked)
	}
	payload := map[string]any{
		"id":     c.nextID(),
		"method": method,
		"params": params,
	}
	if c.profile.Product == config.ProductFortiManager {
		// FortiManager documents verbose responses for API clients so enum and
		// option fields are returned with their readable values.
		payload["verbose"] = 1
	}
	if c.profile.Product == config.ProductFortiAnalyzer && method != "exec" && requiresAPIV3(params) {
		payload["jsonrpc"] = "2.0"
	}
	if session != "" {
		payload["session"] = session
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return rpcResponse{}, fmt.Errorf("marshal JSON-RPC request: %w", err)
	}
	resource := firstRPCResource(params)

	held := laneHeldBy(ctx, c)
	waitStarted := time.Now()
	if !held {
		if err := c.lane.acquire(ctx); err != nil {
			return rpcResponse{}, c.laneWaitError(err, resource)
		}
	}
	laneWait := time.Since(waitStarted)
	responseBody, resp, err := c.exchange(ctx, body)
	if !held {
		c.lane.release()
	}
	wire := time.Since(waitStarted) - laneWait
	recordRequest(ctx, resource, laneWait, wire)
	if wire >= slowRequestThreshold {
		slog.Warn("slow Fortinet request", "profile", c.profile.Name, "method", method, "resource", resource, "items", len(params), "duration", wire.Round(time.Millisecond), "background", IsBackground(ctx), "error", err != nil)
	}
	if err != nil {
		info := classifyError(0, 0, err.Error(), err)
		info.Operation = method
		info.Resource = resource
		info.Message = fmt.Sprintf("%s JSON-RPC %s transport failed", c.profile.Name, method)
		if IsBackground(ctx) && errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil {
			info.Message = fmt.Sprintf("%s background request exceeded %s", c.profile.Name, backgroundRequestTimeout)
		}
		return rpcResponse{}, newRPCFailure(info, err)
	}
	if len(responseBody) > defaultMaxResponseBytes {
		return rpcResponse{}, newRPCFailure(ErrorInfo{
			Kind:     ErrorKindResponse,
			Message:  fmt.Sprintf("%s response exceeded the %d MB limit and was not processed", c.profile.Name, defaultMaxResponseBytes>>20),
			Resource: resource,
			Hint:     "The appliance returned more data than the server accepts in one answer. Narrow the request: scope it to one device, package or VDOM, or read fewer records with limit/offset.",
		}, nil)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		message := fmt.Sprintf("%s JSON-RPC %s failed: %s", c.profile.Name, method, http.StatusText(resp.StatusCode))
		info := classifyError(0, resp.StatusCode, message, nil)
		info.Operation = method
		info.Resource = resource
		return rpcResponse{}, newRPCFailure(info, nil)
	}

	var response rpcResponse
	if err := json.Unmarshal(responseBody, &response); err != nil {
		return rpcResponse{}, newRPCFailure(ErrorInfo{
			Kind:     ErrorKindResponse,
			Message:  fmt.Sprintf("Could not decode the %s JSON-RPC response", c.profile.Name),
			Resource: resource,
			Hint:     c.productName() + " returned a response that the client could not decode.",
		}, err)
	}
	if response.Error != nil {
		value, _ := decodeRPCValue(response.Error.Code)
		code := intValue(value)
		info := applianceError(code, response.Error.Message)
		info.Operation = method
		info.Resource = resource
		return rpcResponse{}, newRPCFailure(info, nil)
	}
	return response, nil
}

// exchange sends one request body and reads the answer, at most one byte
// beyond the response limit so an oversized answer is recognised as such.
// Background requests get their own bound on the wire (not on the lane
// wait), so they never hold the lane for long.
func (c *rpcClient) exchange(ctx context.Context, body []byte) ([]byte, *http.Response, error) {
	if IsBackground(ctx) {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, backgroundRequestTimeout)
		defer cancel()
	} else if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultHTTPTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, nil, fmt.Errorf("create JSON-RPC request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if c.profile.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.profile.APIKey)
	}
	for key, value := range c.profile.Headers {
		req.Header.Set(key, value)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Never parse or buffer an appliance or intermediary error page.
		return nil, resp, nil
	}
	responseBody, err := io.ReadAll(io.LimitReader(resp.Body, defaultMaxResponseBytes+1))
	if err != nil {
		return nil, resp, fmt.Errorf("read response: %w", err)
	}
	return responseBody, resp, nil
}

func requiresAPIV3(params []map[string]any) bool {
	for _, param := range params {
		resource := strings.ToLower(fmt.Sprint(param["url"]))
		for _, prefix := range []string{"/logview/", "/fortiview/", "/report/", "/event/", "/eventmgmt/", "/incidents/"} {
			if strings.HasPrefix(resource, prefix) {
				return true
			}
		}
	}
	return false
}

func hasLoginParam(params []map[string]any) bool {
	for _, p := range params {
		if fmt.Sprint(p["url"]) == "/sys/login/user" {
			return true
		}
	}
	return false
}

func (c *rpcClient) logout(ctx context.Context) error {
	if c.profile.APIKey != "" || c.currentSession() == "" {
		return nil
	}
	_, err := c.post(ctx, "exec", []map[string]any{{"url": "/sys/logout"}}, c.currentSession())
	c.clearSession()
	return err
}

func isSessionError(err error) bool {
	if err == nil {
		return false
	}
	// A request the local policy blocked never reached the appliance, and a
	// FortiGate-relayed body is the managed device's answer, not FortiManager's
	// verdict on our session. Neither may trigger a re-login.
	if errors.Is(err, errPolicyBlocked) || errors.Is(err, errRelayedFortiGate) {
		return false
	}
	// Diagnostic hints and resource names are not authentication evidence.
	message := err.Error()
	if failure, ok := errors.AsType[*rpcFailure](err); ok {
		message = failure.info.Message
	}
	return sessionMessage(message)
}

func sessionMessage(message string) bool {
	message = strings.ToLower(message)
	for _, marker := range []string{"invalid session", "session expired", "session timeout", "not authenticated", "unauthorized", "login required", "invalid credential"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func resultStatusError(result any) error {
	return statusError(result, false)
}

func statusError(result any, proxied bool) error {
	var walk func(any, bool) error
	walk = func(value any, relayed bool) error {
		switch typed := value.(type) {
		case []any:
			for _, child := range typed {
				if err := walk(child, relayed); err != nil {
					return err
				}
			}
		case map[string]any:
			// FortiManager reports its own status on the outer result. A
			// managed target has a separate status and FortiOS response.
			relayed = relayed || proxied && field(typed, "target") != nil
			if status, ok := field(typed, "status").(map[string]any); ok {
				code := intValue(field(status, "code"))
				if code != 0 {
					message := stringValueValue(field(status, "message", "msg"))
					info := applianceError(code, message)
					failure := newRPCFailure(info, nil)
					if relayed {
						return relayedFailure(failure, typed)
					}
					return failure
				}
			}
			if proxied && relayed {
				// FortiManager can report a successful proxy exchange while the
				// relayed FortiOS request itself failed.
				if status := intValue(field(typed, "http_status")); status >= 400 {
					info := classifyError(0, status, "FortiGate rejected the proxied read", nil)
					if status == 400 || status == 405 || status == 422 {
						info.Kind = ErrorKindInvalid
					}
					info.HTTPStatus = 0
					return relayedFailure(newRPCFailure(info, nil), typed)
				}
			}
			// A target wraps its FortiOS response. Stop at that envelope:
			// nested monitor records can have their own status fields.
			if relayed {
				return walk(field(typed, "response"), true)
			}
			for key, child := range typed {
				if strings.EqualFold(key, "status") || strings.EqualFold(key, "url") || strings.EqualFold(key, "resource") || strings.EqualFold(key, "path") {
					continue
				}
				if err := walk(child, relayed || proxied && strings.EqualFold(key, "response")); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(result, false)
}

func firstRPCResource(params []map[string]any) string {
	if len(params) == 0 {
		return ""
	}
	return diagnosticPath(fmt.Sprint(params[0]["url"]))
}

func collectStatusMaps(value any, statuses *[]map[string]any) {
	switch typed := value.(type) {
	case []any:
		for _, child := range typed {
			collectStatusMaps(child, statuses)
		}
	case map[string]any:
		for key, child := range typed {
			if strings.EqualFold(key, "status") {
				if status, ok := child.(map[string]any); ok {
					*statuses = append(*statuses, status)
				}
			}
		}
	}
}

func sessionFromResult(result any) string {
	if resultMap, ok := result.(map[string]any); ok {
		if session := stringValueValue(field(resultMap, "session")); session != "" {
			return session
		}
		if nested, ok := resultMap["result"]; ok {
			return sessionFromResult(nested)
		}
	}
	if records, ok := result.([]any); ok {
		for _, record := range records {
			if session := sessionFromResult(record); session != "" {
				return session
			}
		}
	}
	return ""
}

func decodeRPCValue(raw json.RawMessage) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	err := decoder.Decode(&value)
	return value, err
}

func stringValue(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	value, err := decodeRPCValue(raw)
	if err != nil {
		return ""
	}
	return stringValueValue(value)
}

func stringValueValue(value any) string {
	switch typed := value.(type) {
	case string:
		return typed
	case json.Number:
		return typed.String()
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case int:
		return strconv.Itoa(typed)
	case nil:
		return ""
	default:
		return fmt.Sprint(typed)
	}
}

func field(m map[string]any, names ...string) any {
	for _, name := range names {
		if value, ok := m[name]; ok {
			return value
		}
	}
	for key, value := range m {
		for _, name := range names {
			if strings.EqualFold(key, name) {
				return value
			}
		}
	}
	return nil
}

func normalizePath(parts ...string) string {
	encoded := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.Trim(part, "/")
		if part != "" {
			encoded = append(encoded, escapeJSONRPCPathSegment(part))
		}
	}
	return "/" + strings.Join(encoded, "/")
}

func escapeJSONRPCPathSegment(value string) string {
	// Fortinet's JSON-RPC resource grammar contains named subresources with
	// literal spaces, for example "object member" and "scope member". Those
	// spaces are part of the JSON-RPC path token, not HTTP URL separators.
	return strings.ReplaceAll(url.PathEscape(value), "%20", " ")
}

// normalizePathWithNestedSegment preserves slash-separated FortiManager paths
// such as "emea/spain/ppkg" while still escaping each individual segment.
// Policy-package paths are hierarchical in FortiManager; escaping the whole
// value would make the appliance look for a package literally named
// "emea%2Fspain%2Fppkg".
func normalizePathWithNestedSegment(prefix []string, nested string, suffix ...string) (string, error) {
	parts, err := nestedPathSegments(nested)
	if err != nil {
		return "", err
	}
	all := make([]string, 0, len(prefix)+len(parts)+len(suffix))
	all = append(all, prefix...)
	all = append(all, parts...)
	all = append(all, suffix...)
	return normalizePath(all...), nil
}

func nestedPathSegments(value string) ([]string, error) {
	value = strings.Trim(value, "/")
	if value == "" {
		return nil, fmt.Errorf("nested path must not be empty")
	}
	segments := strings.Split(value, "/")
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." || strings.ContainsAny(segment, "\r\n?#") {
			return nil, fmt.Errorf("invalid nested path %q", value)
		}
	}
	return segments, nil
}

func normalizeRPCPath(value string) string {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "/") {
		value = "/" + value
	}
	return path.Clean(value)
}

// ValidateReadScope checks the route's actual ADOM selector before a generic
// read. A filter or an ADOM-like segment in an unrelated route does not scope it.
func ValidateReadScope(resource string, restricted bool, validateADOM func(string) error) error {
	resource = normalizeRPCPath(resource)
	canonical, err := policyResourcePath(resource)
	if err != nil {
		return err
	}
	if restricted && (strings.ContainsRune(canonical, '\\') || strings.ContainsRune(resource, '#')) {
		return fmt.Errorf("resource %q contains an ambiguous path separator or fragment", diagnosticPath(resource))
	}
	pathPart, _, _ := strings.Cut(resource, "?")
	parts := strings.Split(strings.TrimPrefix(pathPart, "/"), "/")
	// Decode the route segments individually so an escaped slash cannot
	// turn an unscoped route into an apparently scoped one.
	for index := range min(len(parts), 4) {
		parts[index], _ = url.PathUnescape(parts[index])
	}
	if len(parts) == 2 && parts[0] == "sys" && parts[1] == "status" {
		return nil
	}
	adom := ""
	if len(parts) >= 3 && strings.EqualFold(parts[1], "adom") {
		switch strings.ToLower(parts[0]) {
		case "dvmdb", "logview", "fortiview", "report", "event", "eventmgmt", "incidents":
			adom = parts[2]
		}
	}
	if len(parts) >= 4 && parts[0] == "pm" && (parts[1] == "config" || parts[1] == "pkg") && strings.EqualFold(parts[2], "adom") {
		adom = parts[3]
	}
	if adom != "" {
		if restricted && (strings.TrimSpace(adom) != adom || strings.ContainsAny(adom, "/?#")) {
			return fmt.Errorf("ADOM %q in resource %q contains an ambiguous character", adom, diagnosticPath(resource))
		}
		return validateADOM(adom)
	}
	if restricted {
		return fmt.Errorf("resource %q requires an explicit ADOM path on a profile with an ADOM allowlist; use a configured ADOM, for example /dvmdb/adom/<adom>/device", diagnosticPath(resource))
	}
	return nil
}

// fortiOSStatusHint explains the HTTP status a FortiGate returned inside a
// FortiManager proxy response.
func fortiOSStatusHint(status int) string {
	switch {
	case status == 400:
		return "The FortiGate rejected the request parameters (HTTP 400), so FortiManager reports it as an invalid url. Check that every parameter value is valid for this FortiOS release; for policy-lookup, srcintf must be an interface name, not a zone."
	case status == 404:
		return "The FortiGate does not provide this REST resource on its FortiOS release (HTTP 404). Use a resource documented for that release."
	case status == 405:
		return "The FortiGate does not accept this HTTP method or action for the resource (HTTP 405). FortiOS monitor reads usually need the /select action; some lookups accept only POST."
	case status == 401 || status == 403:
		return "The FortiGate refused FortiManager's proxied request (HTTP " + strconv.Itoa(status) + "). The FortiManager-to-FortiGate management credentials lack access to this resource; this is not the MCP server's API account."
	case status == 424:
		return "The FortiGate reported a failed dependency (HTTP 424): a required parameter is missing or a referenced object does not exist."
	case status >= 500:
		return "The FortiGate failed while serving the request (HTTP " + strconv.Itoa(status) + "); retry later or check the FortiGate."
	}
	return ""
}

// Read the device HTTP status only from the failed target or its direct
// response. Other targets and observed monitor rows have independent statuses.
func relayedFailure(err error, item map[string]any) error {
	err = markRelayedFortiGate(err)
	response, _ := field(item, "response").(map[string]any)
	status := intValue(field(response, "http_status"))
	if status == 0 {
		status = intValue(field(item, "http_status"))
	}
	if status != 0 {
		err = errorWithFortiGateStatus(err, status)
		err = errorWithDetail(err, fmt.Sprintf("FortiGate response HTTP %d", status))
		if hint := fortiOSStatusHint(status); hint != "" {
			err = errorWithHint(err, hint)
		}
	}
	return err
}

func diagnosticPath(resource string) string {
	path, _, _ := strings.Cut(strings.TrimSpace(resource), "?")
	path, _, _ = strings.Cut(path, "#")
	return path
}

func invalidResponse(resource, message string) error {
	return newRPCFailure(ErrorInfo{Kind: ErrorKindResponse, Message: message, Resource: diagnosticPath(resource), Hint: "Check the appliance API version and response shape. A missing collection cannot establish an empty result."}, nil)
}

// Classify the original message once. Preserve retry signals using fixed text
// so neither a device exception nor a relayed response enters diagnostics.
func applianceError(code int, message string) ErrorInfo {
	info := classifyError(code, 0, message, nil)
	info.Code = code
	switch {
	case sessionMessage(message):
		info.Message = "Invalid session or credentials"
	case timeFormatErrorInfo(info):
		info.Message = "Invalid time range or format"
	case info.Kind == ErrorKindPermission:
		info.Message = "No permission for the resource"
	default:
		info.Message = "Appliance rejected the JSON-RPC request"
	}
	return info
}

func truncate(value string, max int) string {
	if max <= 0 || len(value) <= max {
		return value
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut] + "..."
}
