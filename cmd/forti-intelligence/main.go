package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	_ "time/tzdata"

	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/mcpserver"
	"github.com/synit-io/forti-intelligence/internal/service"
)

const (
	httpDrainTimeout   = 30 * time.Second
	shutdownBudget     = httpDrainTimeout + 10*time.Second
	maxParallelLogouts = 4
)

func main() {
	configPath := flag.String("config", "", "YAML configuration path; FORTI_INTELLIGENCE_CONFIG is used when empty. Also checked in XDG locations: ~/.config/forti-intelligence/config.yaml, /etc/forti-intelligence/config.yaml")
	transport := flag.String("transport", "stdio", "transport: stdio or http")
	listen := flag.String("listen", "", "HTTP listen address override")
	debug := flag.Bool("debug", false, "Enable debug-level logging")
	logJSON := flag.Bool("log-json", false, "Write logs as JSON. FORTI_INTELLIGENCE_LOG_JSON=1 does the same.")
	checkConfig := flag.Bool("check-config", false, "Validate configuration and transport without starting the server")
	versionFlag := flag.Bool("version", false, "Print version and exit")
	healthcheck := flag.String("healthcheck", "", "Exit 0 only on HTTP 200. Use \"auto\" to probe with the server configuration, or pass a URL to use FORTI_MCP_HTTP_TOKEN.")
	flag.Parse()

	if *versionFlag {
		fmt.Printf("Forti Intelligence MCP Server version %s\n", mcpserver.ServerVersion)
		os.Exit(0)
	}
	// Determine log level
	logLevel := slog.LevelInfo
	if *debug {
		logLevel = slog.LevelDebug
	}
	logOptions := &slog.HandlerOptions{Level: logLevel}
	var logHandler slog.Handler = slog.NewTextHandler(os.Stderr, logOptions)
	if *logJSON || logJSONRequested() {
		logHandler = slog.NewJSONHandler(os.Stderr, logOptions)
	}
	logger := slog.New(logHandler)
	// The CLI owns the process. Include package-level diagnostics from
	// appliance clients and detached jobs in the same stderr format.
	slog.SetDefault(logger)
	if strings.TrimSpace(*healthcheck) != "" {
		os.Exit(runHealthcheck(*healthcheck, *configPath, *listen))
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		logger.Error("configuration failed", "error", err)
		os.Exit(2)
	}
	if *listen != "" {
		cfg.Server.ListenAddress = *listen
	}
	if err := cfg.Validate(); err != nil {
		logger.Error("configuration failed", "error", err)
		os.Exit(2)
	}
	mode := strings.ToLower(strings.TrimSpace(*transport))
	switch mode {
	case "stdio":
	case "http", "streamable-http", "streamable_http":
		_, port, err := net.SplitHostPort(cfg.Server.ListenAddress)
		if err == nil {
			if port == "" {
				err = fmt.Errorf("missing port")
			} else {
				_, err = net.LookupPort("tcp", port)
			}
		}
		if err != nil {
			logger.Error("invalid HTTP listen address", "error", err)
			os.Exit(2)
		}
		mode = "http"
	default:
		logger.Error("unknown transport", "transport", *transport)
		os.Exit(2)
	}
	if err := config.ValidateHTTPExposure(mode, cfg.Server.ListenAddress, cfg.Server.HTTPBearerToken, cfg.Server.HTTPTrustedProxy); err != nil {
		logger.Error("configuration failed", "error", err)
		os.Exit(2)
	}
	logEffectiveConfiguration(logger, cfg)
	if *checkConfig {
		logger.Info("configuration valid", "transport", mode)
		return
	}
	audit, err := mcpserver.NewAuditLog(nil, cfg.Server.Audit.Syslog, logger,
		mcpserver.WithTrustedAuditUser(cfg.Server.HTTPTrustedProxy || strings.TrimSpace(cfg.Server.HTTPBearerToken) != ""))
	if err != nil {
		logger.Error("configuration failed", "error", err)
		os.Exit(2)
	}

	managers, analyzers, closeClients, err := buildClients(cfg, logger)
	if err != nil {
		logger.Error("client setup failed", "error", err)
		os.Exit(2)
	}
	// Exit only after the deferred cleanup below has logged out of the
	// appliances: os.Exit skips deferred calls. Registered first, runs last.
	exitCode := 0
	defer func() {
		if exitCode != 0 {
			os.Exit(exitCode)
		}
	}()
	defer audit.Close()
	defer func() {
		if err := closeClients(); err != nil {
			logger.Warn("client shutdown failed", "error", err)
		}
	}()

	healthManagers = managers
	store := inventory.NewStore(managers, cfg.RefreshIntervalDuration(), cfg.Server.MaxConcurrentCalls)
	store.SetRefreshTimeout(cfg.RefreshTimeoutDuration())
	store.SetLogger(logger)
	app := service.New(cfg, store, managers, analyzers)
	if cfg.Rating.HasDedicatedCredentials() {
		// The dedicated rating account shares the FortiManager connection
		// settings of its profile but only ever sends the rating lookup.
		ratingProfile, err := cfg.RatingProfile()
		if err != nil {
			logger.Error("rating account setup failed", "error", err)
			exitCode = 2
			return
		}
		ratingClient, err := fortinet.NewFortiManagerRatingClient(ratingProfile)
		if err != nil {
			logger.Error("rating account setup failed", "error", err)
			exitCode = 2
			return
		}
		defer func() {
			if err := ratingClient.Close(); err != nil {
				logger.Warn("rating account logout failed", "error", err)
			}
		}()
		app.SetRatingClient(strings.TrimSuffix(ratingProfile.Name, "/rating"), ratingClient)
	}
	mcpServer := mcpserver.NewWithAudit(app, cfg.Server, logger, audit)

	ctx, stop := context.WithCancel(context.Background())
	// Register once so a second signal can arrive while cancellation starts.
	force := make(chan os.Signal, 2)
	signal.Notify(force, os.Interrupt, syscall.SIGTERM)
	go func() {
		select {
		case <-force:
			stop()
		case <-ctx.Done():
		}
		code := shutdownExitCode(force, shutdownBudget)
		if code == 130 {
			logger.Warn("second shutdown signal received; exiting without waiting for background work")
		} else {
			logger.Error("shutdown deadline expired; some requests or logouts may be unfinished", "timeout", shutdownBudget)
		}
		os.Exit(code)
	}()
	// Inventory loads in the background so the MCP transport answers at once;
	// tools report "still loading" until the first snapshot is published.
	store.Start(ctx)
	// Start the same shutdown budget on stdio EOF or transport failure.
	// Cancel both work sources before waiting, then close the clients.
	defer app.WaitBackground()
	defer store.Stop()
	defer app.Shutdown()
	defer stop()
	logger.Info("inventory refresh started in background", "refresh_interval", cfg.RefreshIntervalDuration(), "refresh_timeout", cfg.RefreshTimeoutDuration())

	if mode == "stdio" {
		if err := mcpServer.RunStdio(ctx); err != nil && ctx.Err() == nil {
			logger.Error("stdio server stopped", "error", err)
			exitCode = 1
			return
		}
	} else {
		// Both tool calls and background refresh work may outlast the default
		// HTTP budget; allow either configured timeout plus response overhead.
		writeTimeout := max(2*time.Minute,
			max(cfg.RequestTimeoutDuration(), cfg.RefreshTimeoutDuration())+30*time.Second)
		if err := runHTTP(ctx, mcpServer, cfg.Server.ListenAddress, cfg.Server.MCPPath, cfg.Server.HTTPBearerToken, writeTimeout, httpDrainTimeout, logger, func() map[string]any { return inventoryHealth(store) }, func() bool { return inventoryReady(store) }); err != nil {
			logger.Error("HTTP server stopped", "error", err)
			exitCode = 1
			return
		}
	}
}

func shutdownExitCode(force <-chan os.Signal, budget time.Duration) int {
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-force:
		return 130
	case <-timer.C:
		return 1
	}
}

func logEffectiveConfiguration(logger *slog.Logger, cfg config.Config) {
	logger.Info("configuration loaded", "source", cfg.SourcePath, "profiles", len(cfg.Profiles))
	for _, profile := range cfg.Profiles {
		scope := "unrestricted"
		selected, _ := cfg.Profile("", profile.Product)
		attrs := []any{"profile", profile.Name, "product", profile.Product, "default", selected.Name == profile.Name}
		if len(profile.ADOMs) > 0 {
			scope = "allowlist"
			attrs = append(attrs, "adoms", profile.ADOMs)
		}
		attrs = append(attrs, "adom_scope", scope)
		logger.Info("profile ADOM scope", attrs...)
	}
	rating := []any{}
	if cfg.Rating.Device != "" {
		rating = append(rating, "device", cfg.Rating.Device)
	}
	if cfg.Rating.HasDedicatedCredentials() {
		rating = append(rating, "account", "dedicated rating account")
	}
	if len(rating) > 0 {
		logger.Info("FortiGuard rating through FortiManager", rating...)
		logger.Info("FortiGuard URL rating uses proxied POST requests that require JSON API Read-Write on the selected FortiManager account. Permissions have not been checked at startup; this message does not indicate an access failure.")
	}
}

func buildClients(cfg config.Config, logger *slog.Logger) (map[string]fortinet.Manager, map[string]fortinet.Analyzer, func() error, error) {
	managers := make(map[string]fortinet.Manager)
	analyzers := make(map[string]fortinet.Analyzer)
	closeBuilt := func() error {
		var wg sync.WaitGroup
		var once sync.Once
		var firstErr error
		slots := make(chan struct{}, maxParallelLogouts)
		logout := func(name string, client io.Closer) {
			slots <- struct{}{}
			wg.Go(func() {
				defer func() { <-slots }()
				if err := client.Close(); err != nil {
					logger.Warn("appliance logout failed", "profile", name, "error", err)
					once.Do(func() { firstErr = err })
				}
			})
		}
		for name, client := range managers {
			logout(name, client)
		}
		for name, client := range analyzers {
			logout(name, client)
		}
		wg.Wait()
		return firstErr
	}
	for _, profile := range cfg.Profiles {
		var err error
		switch profile.Product {
		case config.ProductFortiManager:
			var client fortinet.Manager
			client, err = fortinet.NewFortiManager(profile)
			if err == nil {
				managers[profile.Name] = client
			}
		case config.ProductFortiAnalyzer:
			var client fortinet.Analyzer
			client, err = fortinet.NewFortiAnalyzer(profile)
			if err == nil {
				analyzers[profile.Name] = client
			}
		}
		if err != nil {
			_ = closeBuilt()
			return nil, nil, func() error { return nil }, err
		}
	}
	return managers, analyzers, closeBuilt, nil
}

// healthManagers lets /healthz report per-profile transient denials.
var healthManagers map[string]fortinet.Manager

// inventoryReady is true once a refresh published inventory that a tool can
// use. A later refresh keeps serving that snapshot, so the process stays ready;
// a first refresh that produced only errors is not ready.
func inventoryReady(store *inventory.Store) bool {
	return store.Usable()
}

// inventoryHealth summarizes inventory readiness for /healthz. The endpoint
// stays HTTP 200 while the process serves requests; readiness and stale
// profiles are reported in the body for monitoring.
func inventoryHealth(store *inventory.Store) map[string]any {
	snapshot := store.Snapshot()
	stale := make([]string, 0)
	for _, profile := range snapshot.Profiles {
		if profile.Stale {
			stale = append(stale, profile.Profile)
		}
	}
	health := map[string]any{
		"inventory_ready":     snapshot.Usable(),
		"refresh_in_progress": snapshot.RefreshInProgress,
		"devices":             len(snapshot.Devices),
		"unavailable_devices": len(snapshot.UnavailableDevices),
		"refresh_errors":      len(snapshot.Errors),
		"stale_profiles":      stale,
	}
	transient := make(map[string]int64)
	for name, manager := range healthManagers {
		if counter, ok := manager.(interface{ TransientDenials() int64 }); ok && counter.TransientDenials() > 0 {
			transient[name] = counter.TransientDenials()
		}
	}
	if len(transient) > 0 {
		// Denials that vanished on re-check mean another client uses the same
		// API credential concurrently; give each server its own API account.
		health["transient_permission_denials"] = transient
	}
	if !snapshot.GeneratedAt.IsZero() {
		health["inventory_generated_at"] = snapshot.GeneratedAt.UTC()
		health["inventory_age_seconds"] = int(time.Since(snapshot.GeneratedAt).Seconds())
		health["last_refresh_duration_seconds"] = store.LastRefreshDuration().Seconds()
	}
	return health
}

func runHTTP(ctx context.Context, mcpServer *mcpserver.Server, address, mcpPath, bearerToken string, writeTimeout, shutdownTimeout time.Duration, logger *slog.Logger, health func() map[string]any, ready func() bool) error {
	mux := newHTTPMux(mcpServer.StreamableHTTPHandler(), mcpPath, bearerToken, logger, mcpServer, health, ready)
	server := &http.Server{
		Addr:              address,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       2 * time.Minute,
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", address, err)
	}
	defer server.Close()
	errCh := make(chan error, 1)
	go func() {
		logger.Info("streamable HTTP server listening", "address", listener.Addr().String(), "path", mcpPath)
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
		close(errCh)
	}()
	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		logger.Info("HTTP server shutting down gracefully", "timeout", shutdownTimeout)
		return server.Shutdown(shutdownCtx)
	case err := <-errCh:
		if err == nil {
			return fmt.Errorf("HTTP listener exited")
		}
		return err
	}
}

// newHTTPMux serves MCP and the operational routes. When bearerToken is set,
// /healthz, /ready, and /metrics require it. The MCP handler authenticates
// itself, including when the token is empty.
func newHTTPMux(mcpHandler http.Handler, mcpPath, bearerToken string, logger *slog.Logger, mcp *mcpserver.Server, health func() map[string]any, ready func() bool) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(mcpPath, mcpHandler)
	mux.Handle("/healthz", mcpserver.GuardLoopbackHost(mcpserver.AuthorizeWithLogger(bearerToken, logger, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := map[string]any{"ok": true, "time": time.Now().UTC()}
		if health != nil {
			maps.Copy(body, health())
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}))))
	mux.Handle("/ready", mcpserver.GuardLoopbackHost(mcpserver.AuthorizeWithLogger(bearerToken, logger, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if ready != nil && !ready() {
			w.WriteHeader(http.StatusServiceUnavailable)
			_ = json.NewEncoder(w).Encode(map[string]any{"ready": false, "reason": "inventory not ready"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"ready": true})
	}))))
	mux.Handle("/metrics", mcpserver.GuardLoopbackHost(mcpserver.AuthorizeWithLogger(bearerToken, logger, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		var snapshot map[string]any
		if health != nil {
			snapshot = health()
		}
		if mcp == nil {
			return
		}
		_, _ = io.WriteString(w, mcp.Prometheus(snapshot))
	}))))
	return mux
}

// healthcheckTarget uses the server configuration only for the automatic
// probe. An explicit URL accepts only a token supplied in the environment.
func healthcheckTarget(rawURL, configPath, listen string) (target, token string, err error) {
	raw := strings.TrimSpace(rawURL)
	if raw != "" && !strings.EqualFold(raw, "auto") {
		return raw, strings.TrimSpace(os.Getenv("FORTI_MCP_HTTP_TOKEN")), nil
	}
	cfg, err := config.Load(configPath)
	if err != nil {
		return "", "", err
	}
	if listen != "" {
		cfg.Server.ListenAddress = listen
	}
	address := strings.TrimSpace(cfg.Server.ListenAddress)
	host, port, splitErr := net.SplitHostPort(address)
	if splitErr != nil || port == "" {
		return "", "", fmt.Errorf("invalid healthcheck listen address %q", address)
	}
	switch host {
	case "", "0.0.0.0", "::", "[::]":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/ready", strings.TrimSpace(cfg.Server.HTTPBearerToken), nil
}

func logJSONRequested() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("FORTI_INTELLIGENCE_LOG_JSON"))) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

// runHealthcheck is the process probe used by the container HEALTHCHECK.
// The runtime has no shell or wget. Exit 0 only on HTTP 200. The bearer token
// and, for "auto", the probe address come from the same configuration the
// server uses, so a token written in YAML does not make the probe fail.
func runHealthcheck(rawURL, configPath, listen string) int {
	target, token, err := healthcheckTarget(rawURL, configPath, listen)
	if err != nil {
		slog.Error("healthcheck configuration failed", "error", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		slog.Error("healthcheck URL is invalid")
		return 1
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		// Transport errors can echo the full URL, including query values.
		slog.Error("healthcheck request failed", "timeout", errors.Is(err, context.DeadlineExceeded))
		return 1
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, response.Body)
	if response.StatusCode != http.StatusOK {
		slog.Error("healthcheck returned a non-200 response", "http_status", response.StatusCode)
		return 1
	}
	return 0
}
