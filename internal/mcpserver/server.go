package mcpserver

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/service"
)

const (
	ServerName = "forti-intelligence"
	// serverInstructions is the standing guidance sent with every session.
	serverInstructions           = `Use this server for read-only Fortinet troubleshooting. For each service-desk question, first restate the symptom in plain language and collect the minimum available context: source, destination, protocol, destination port when applicable, time and timezone for observed failures, direction, and known site/device. Resolve profile, ADOM, FortiGate, VDOM, interface, and package before interpreting policy; never silently choose an ambiguous scope. Prefer investigate_traffic when the source and destination are known along with the destination port or an explicit ICMP, ICMPv6, GRE or ESP protocol. Use resolve_ip_ownership and resolve_route when starting with partial flow details. For a past incident with exact ports, ordered scopes and an absolute window, use investigate_traffic in historical mode. Never project live NAT onto old logs. Add search_fortianalyzer_logs once analyzer scope and time are usable. For traffic to or from a firewall interface use investigate_traffic in local mode. For an accepted rule check get_policy_inspection and compare configured actions with scoped events. Use inventory_status with view=exceptions before maintenance. Select extra checks only as needed. Use get_device_health for scoped samples, get_vpn_status with tunnel for inner flows and compare_configuration_revisions for metadata and manual Diff guidance only. Use get_sdwan_status to separate configured preferences, SLA samples and observed egress. For nested group references use get_policy_usage with recursive=true. Verify the logged device name and check task_complete and page_readable before interpreting empty results. Separate inventory, live policy lookup, configured policy, and FortiAnalyzer log evidence. Explain Fortinet terms briefly while preserving technical identifiers. Report confidence as confirmed, likely, tentative, or inconclusive, include warnings and exact search/inventory scope, and finish with a next action or human Fortinet administrator escalation. Never claim that this server changed appliance state; no tool performs configuration changes.`
	routeTraceGuidance           = "Read path.end before interpreting path.last_managed_device: the last traced FortiGate may be a stopping point. Identify filtering from the carrying policies at every supported hop. Keep ambiguous scopes and alternative destination addresses separate. Do not select one carrying rule from tentative egress or apply transit verdicts to local_in/local_out. Configured routing does not prove delivery, policy permission, NAT translations or return-path symmetry."
	trafficReportingInstructions = "Write plain, complete sentences. Report the conclusion and confidence first, then the flow tuple and a numbered path. Omit ports for GRE, ESP, ICMP and ICMPv6. Provide icmp_type and icmp_code for ICMP when known. Compare configured policy and live policy lookup for the same protocol. For each hop, name profile, ADOM, device, VDOM, ingress and egress, policy/action, and the evidence type and freshness. Explain where traffic stops, which hops remain uncertain, and any observed address or port translation. Report return-path evidence or its absence, then the smallest useful next check. In investigate_traffic, read hops for every traced hop and destination; top-level policy and web_filter cover only the first hop."
)

// ServerVersion is the MCP implementation version. The linker sets it with
// -X github.com/synit-io/forti-intelligence/internal/mcpserver.ServerVersion.
var ServerVersion = "dev"

type Server struct {
	app        *service.Service
	config     config.ServerConfig
	logger     *slog.Logger
	mcp        *mcp.Server
	audit      *AuditLog
	auditTools map[string]struct{}
	toolMu     sync.Mutex
	toolStats  map[string]*toolStat
	// admission bounds how many tool calls execute at once. Each call can hold
	// a FortiManager lane slot, a response buffer and background work, so an
	// unbounded number of concurrent calls multiplies appliance load.
	admission chan struct{}
}

// maxConcurrentToolCalls is the number of tool calls that may run at once.
// Further calls wait for a slot until their own request timeout ends.
const maxConcurrentToolCalls = 16

// admit waits for one of the tool-call slots. A caller that cannot get a slot
// before its deadline is told the server is busy instead of queueing behind
// every other call.
func (s *Server) admit(ctx context.Context) error {
	if s.admission == nil {
		return nil
	}
	select {
	case s.admission <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("the server is busy: %d tool calls are already running and this one did not start in time (%v); retry shortly", maxConcurrentToolCalls, ctx.Err())
	}
}

func (s *Server) releaseSlot() {
	if s.admission == nil {
		return
	}
	<-s.admission
}

func New(app *service.Service, serverConfig config.ServerConfig, logger *slog.Logger) *Server {
	return NewWithAudit(app, serverConfig, logger, nil)
}

func NewWithAudit(app *service.Service, serverConfig config.ServerConfig, logger *slog.Logger, audit *AuditLog) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	if audit == nil {
		audit = &AuditLog{logger: logger}
	}
	server := &Server{
		app:        app,
		config:     serverConfig,
		logger:     logger,
		audit:      audit,
		auditTools: make(map[string]struct{}),
		admission:  make(chan struct{}, maxConcurrentToolCalls),
	}
	server.mcp = mcp.NewServer(&mcp.Implementation{Name: ServerName, Version: ServerVersion}, &mcp.ServerOptions{
		Logger:       sdkLogger(logger),
		Instructions: server.toolInstructions(serverInstructions + " " + trafficReportingInstructions + " " + routeTraceGuidance + " " + "Start IP ownership questions with resolve_ip_ownership. Reuse its scoped interface, zone and package candidates instead of full interface dumps. Inspect freshness and errors; retain overlaps separately. Connected ownership is not forwarding: use resolve_route for configured routing, and the live routing table when dynamic routing or SD-WAN health can change the result. For a missing BGP prefix, use get_routing_neighbors with the exact prefix and VRF. Compare peers before filtering by peer. For website questions, trace the client's path with follow=true, rate the URL once, and check filtering at every scoped hop with the carrying policy when known. Inventory refreshes in the background; call refresh_inventory only for requested current data or a known FortiManager change. Resume timed-out FortiAnalyzer searches with their task_id. Act on error hints before retrying."),
	})
	server.registerTools()
	server.mcp.AddReceivingMiddleware(server.auditRequests)
	return server
}

func (s *Server) MCPServer() *mcp.Server {
	return s.mcp
}

func (s *Server) StreamableHTTPHandler() http.Handler {
	// MCP 2026-07-28 requires the modern Streamable HTTP request model to be
	// stateless. The application retains vendor sessions and inventory caches;
	// those are intentionally independent from MCP transport sessions.
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return s.mcp
	}, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 true,
		PropagateRequestCancellation: true,
		Logger:                       sdkLogger(s.logger),
	})
	authorized := AuthorizeWithLogger(s.config.HTTPBearerToken, s.logger, handler)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !validOrigin(r, s.config.HTTPTrustedProxy) {
			http.Error(w, "Forbidden: invalid Origin", http.StatusForbidden)
			return
		}
		authorized.ServeHTTP(w, r)
	})
}

// Check every supplied Origin, including GETs and requests with Fetch Metadata.
// A trusted terminating proxy must overwrite both forwarded values.
func validOrigin(r *http.Request, trustedProxy bool) bool {
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	scheme, host := "http", r.Host
	if r.TLS != nil {
		scheme = "https"
	}
	if trustedProxy {
		proto, authority := r.Header.Values("X-Forwarded-Proto"), r.Header.Values("X-Forwarded-Host")
		if len(proto) != len(authority) || len(proto) > 1 {
			return false
		}
		if len(proto) == 1 {
			scheme, host = proto[0], authority[0]
		}
	}
	origin, err := url.Parse(origins[0])
	return err == nil && (scheme == "https" || scheme == "http") && origin.Hostname() != "" &&
		!strings.ContainsAny(host, ", /?#@") && strings.EqualFold(origin.Host, host) &&
		strings.EqualFold(origins[0], scheme+"://"+host)
}

// Authorize requires Authorization: Bearer when token is set. The scheme is
// case-insensitive. An empty token leaves the handler open. Rejections are
// counted and logged (rate-limited) so token guessing, a rotated token and a
// stale client are visible in the diagnostics and in the metrics.
func Authorize(token string, next http.Handler) http.Handler {
	return AuthorizeWithLogger(token, slog.Default(), next)
}

// AuthorizeWithLogger is Authorize with an explicit diagnostics logger.
func AuthorizeWithLogger(token string, logger *slog.Logger, next http.Handler) http.Handler {
	configured := strings.TrimSpace(token)
	if configured == "" || next == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !bearerMatches(r.Header.Get("Authorization"), configured) {
			rejectedAuthTotal.Add(1)
			logAuthRejection(logger, r)
			w.Header().Set("WWW-Authenticate", `Bearer realm="forti-intelligence"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// rejectedAuthTotal counts requests refused by the bearer check.
var rejectedAuthTotal atomic.Int64

// RejectedAuthRequests reports how many HTTP requests failed authentication.
func RejectedAuthRequests() int64 { return rejectedAuthTotal.Load() }

const authRejectionLogInterval = 5 * time.Second

var (
	authLogMu         sync.Mutex
	authLogLast       time.Time
	authLogSuppressed int64
)

// logAuthRejection records a refused request without its credentials. Repeated
// attempts are summarised instead of writing one line per request.
func logAuthRejection(logger *slog.Logger, r *http.Request) {
	if logger == nil {
		logger = slog.Default()
	}
	authLogMu.Lock()
	now := time.Now()
	if !authLogLast.IsZero() && now.Sub(authLogLast) < authRejectionLogInterval {
		authLogSuppressed++
		authLogMu.Unlock()
		return
	}
	suppressed := authLogSuppressed
	authLogSuppressed = 0
	authLogLast = now
	authLogMu.Unlock()
	attrs := []any{"remote", r.RemoteAddr, "host", r.Host, "path", r.URL.Path, "authorization_present", r.Header.Get("Authorization") != ""}
	if suppressed > 0 {
		attrs = append(attrs, "suppressed_since_last", suppressed)
	}
	logger.Warn("MCP request rejected: invalid or missing bearer token", attrs...)
}

// GuardLoopbackHost rejects requests that reach a loopback listener with a
// non-loopback Host header. The MCP Streamable HTTP handler applies the same
// DNS-rebinding check to /mcp; the operational routes need it as well.
func GuardLoopbackHost(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && local != nil {
			host, _, err := net.SplitHostPort(local.String())
			if err == nil && isLoopbackName(host) && !isLoopbackName(requestHostname(r.Host)) {
				http.Error(w, "Forbidden: invalid Host header "+strconv.Quote(r.Host), http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func requestHostname(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		return name
	}
	return strings.Trim(host, "[]")
}

func isLoopbackName(host string) bool {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if name == "" {
		return false
	}
	if name == "localhost" {
		return true
	}
	address, err := netip.ParseAddr(strings.Trim(name, "[]"))
	return err == nil && address.Unmap().IsLoopback()
}

func bearerMatches(header, configured string) bool {
	const prefix = "bearer "
	if len(header) < len(prefix) || !strings.EqualFold(header[:len(prefix)], prefix) {
		return false
	}
	token := strings.TrimSpace(header[len(prefix):])
	return subtle.ConstantTimeCompare([]byte(token), []byte(configured)) == 1
}

// sdkLogger passes only the SDK's warnings and errors: it logs several
// informational lines per call that repeat what "MCP tool completed" says.
func sdkLogger(logger *slog.Logger) *slog.Logger {
	return slog.New(minLevelHandler{Handler: logger.Handler(), min: slog.LevelWarn})
}

type minLevelHandler struct {
	slog.Handler
	min slog.Level
}

func (h minLevelHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.min && h.Handler.Enabled(ctx, level)
}

func (h minLevelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return minLevelHandler{Handler: h.Handler.WithAttrs(attrs), min: h.min}
}

func (h minLevelHandler) WithGroup(name string) slog.Handler {
	return minLevelHandler{Handler: h.Handler.WithGroup(name), min: h.min}
}

type toolStat struct {
	ok, failed                      int64
	duration, admission, lane, wire time.Duration
	admissionFailures, laneFailures int64
	fortinetRequests                int64
	results                         map[resultKey]*resultStat
}

func (s *Server) recordTool(name, outcome string, duration, admission time.Duration, admitted bool, requests fortinet.RequestStatsSnapshot) {
	s.toolMu.Lock()
	defer s.toolMu.Unlock()
	if s.toolStats == nil {
		s.toolStats = make(map[string]*toolStat)
	}
	stat := s.toolStats[name]
	if stat == nil {
		stat = &toolStat{}
		s.toolStats[name] = stat
	}
	if outcome == "ok" {
		stat.ok++
	} else {
		stat.failed++
	}
	stat.duration += duration
	stat.admission += admission
	if !admitted {
		stat.admissionFailures++
	}
	stat.lane += requests.LaneWait
	stat.laneFailures += requests.LaneFailures
	stat.wire += requests.Wire
	stat.fortinetRequests += requests.Requests
}

func (s *Server) RunStdio(ctx context.Context) error {
	return s.mcp.Run(ctx, &mcp.StdioTransport{})
}

// result encodes the value once as compact JSON text. Returning it again as
// the typed output would make the SDK marshal it a second time and send both
// copies on the wire; MCP clients read the text block. A result above
// maxBytes is replaced by an explicit error with bounded recovery metadata
// where supported.
func result(tool string, value any, maxBytes int) (*mcp.CallToolResult, any, error) {
	response, _, err := encodeResult(tool, value, maxBytes)
	return response, nil, err
}

// narrowingAdvice says how to make a tool's result smaller.
func narrowingAdvice(tool string) string {
	switch tool {
	case "inventory_status", "refresh_inventory":
		return "Use inventory_status with profile, adom, device and limit=1. Omit raw records, routes and interfaces. In the exceptions view request one check at a time. If a single row still exceeds the cap, use a focused route or interface tool."
	case "list_firewall_policies":
		return "Pass device or package, policy_id, or a smaller limit and page with offset."
	case "list_policy_objects":
		return "Pass name for one object, or a smaller limit and page with offset."
	case "get_fortigate_settings":
		return "Request a narrower FortiOS resource or add FortiOS query parameters such as ?count=, ?filter= or ?format=."
	case "get_fortimanager_status", "get_fortianalyzer_data":
		return "Add fields, filter or range to data, or read a single object path."
	case "search_fortianalyzer_logs":
		return "Check next_action. For omitted rows retry the SAME offset with a smaller limit if possible. At limit 1 narrow the original filter or time range. Recover unknown scope first."
	case "investigate_traffic":
		return "For local mode narrow the window or omit include_logs. For historical mode narrow the time window or supply fewer hops. For current mode request detail=compact, scope device/vdom and one destination address, omit include_logs and per_hop_logs, or use focused ownership, routing and policy tools."
	case "get_policy_inspection":
		return "Omit incident or narrow its window. Use list_firewall_policies with policy_id for references."
	case "get_policy_usage":
		return "For recursive references reduce limit and max_depth. Use policy_id for one live counter."
	case "get_routing_neighbors":
		return "Select one peer and VRF. Supply an exact prefix for BGP paths and active routes."
	case "get_sdwan_status":
		return "Request a single member by interface name or one rule_id."
	case "get_firewall_sessions":
		return "Pass source_ip, destination_ip, policy_id, or a smaller count."
	case "count_fortianalyzer_logs":
		return "Narrow the filter, time range, device, or focus."
	case "lookup_firewall_policy", "check_web_filter", "resolve_route":
		return "Scope the call with device (and vdom), or pass a single address instead of a hostname."
	default:
		return "Narrow the request scope."
	}
}

func (s *Server) toolError(ctx context.Context, req *mcp.CallToolRequest, tool string, err error) (*mcp.CallToolResult, any, error) {
	attrs := []any{"tool", tool, "error", err}
	if details := fortinet.DescribeError(err); details.Kind != "" {
		attrs = append(attrs, "kind", details.Kind, "retryable", details.Retryable)
		if details.Operation != "" {
			attrs = append(attrs, "operation", details.Operation)
		}
		if details.Code != 0 {
			attrs = append(attrs, "code", details.Code)
		}
		if details.HTTPStatus != 0 {
			attrs = append(attrs, "http_status", details.HTTPStatus)
		}
		if details.Resource != "" {
			attrs = append(attrs, "resource", details.Resource)
		}
		if details.Hint != "" {
			attrs = append(attrs, "hint", details.Hint)
		}
	}
	if req != nil && req.Session != nil {
		// This is empty for the server's stateless Streamable HTTP transport
		// by design. Include it when a stateful transport supplies one, without
		// logging request arguments or credentials.
		attrs = append(attrs, "session_id", req.Session.ID())
	}
	s.logger.Error("MCP tool failed", append(attrs, "audit_id", auditID(ctx))...)
	return nil, nil, err
}

func readonlyAnnotations(title string) *mcp.ToolAnnotations {
	falseValue := false
	trueValue := true
	return &mcp.ToolAnnotations{
		Title:           title,
		ReadOnlyHint:    true,
		IdempotentHint:  true,
		DestructiveHint: &falseValue,
		OpenWorldHint:   &trueValue,
	}
}

// toolInstructions avoids recommending unavailable tools in restricted deployments.
func (s *Server) toolInstructions(full string) string {
	for _, enabled := range s.config.Tools {
		if !enabled {
			return "Some tools are disabled by the administrator. Apply the workflows below only with advertised tools; names in instructions, descriptions and continuation results do not establish availability. If a required tool is unavailable, state the evidence gap and request a human check. " + full
		}
	}
	return full
}
