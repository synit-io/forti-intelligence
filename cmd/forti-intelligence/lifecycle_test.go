package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/synit-io/forti-intelligence/internal/config"
	"github.com/synit-io/forti-intelligence/internal/inventory"
	"github.com/synit-io/forti-intelligence/internal/mcpserver"
	"github.com/synit-io/forti-intelligence/internal/service"
)

type listenerLog struct{ started chan string }

func (h listenerLog) Enabled(context.Context, slog.Level) bool { return true }
func (h listenerLog) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h listenerLog) WithGroup(string) slog.Handler            { return h }
func (h listenerLog) Handle(_ context.Context, record slog.Record) error {
	if record.Message == "streamable HTTP server listening" {
		record.Attrs(func(attr slog.Attr) bool {
			if attr.Key == "address" {
				h.started <- attr.Value.String()
			}
			return true
		})
	}
	return nil
}

func lifecycleServer() *mcpserver.Server {
	cfg := config.Default()
	return mcpserver.New(service.New(cfg, inventory.NewStore(nil, 0, 1), nil, nil), cfg.Server, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func TestHTTPStartupRejectsOccupiedAddress(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	err = runHTTP(context.Background(), lifecycleServer(), listener.Addr().String(), "/mcp", "", time.Second, time.Second, slog.Default(), nil, nil)
	var networkError *net.OpError
	if !errors.As(err, &networkError) || !strings.Contains(err.Error(), "listen on") {
		t.Fatalf("startup error=%v", err)
	}
}

func TestHTTPShutdownDrainsOrClosesActiveRequest(t *testing.T) {
	for _, timeout := range []bool{false, true} {
		name, shutdownTimeout := "drain", time.Second
		if timeout {
			name, shutdownTimeout = "timeout", 30*time.Millisecond
		}
		t.Run(name, func(t *testing.T) {
			entered, release, handlerDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var releaseOnce sync.Once
			ctx, cancel := context.WithCancel(context.Background())
			started := make(chan string, 1)
			finished, stopped := make(chan error, 1), make(chan struct{})
			go func() {
				defer close(stopped)
				finished <- runHTTP(ctx, lifecycleServer(), "127.0.0.1:0", "/mcp", "", time.Second, shutdownTimeout, slog.New(listenerLog{started}), nil, func() bool {
					close(entered)
					<-release
					close(handlerDone)
					return true
				})
			}()
			t.Cleanup(func() {
				releaseOnce.Do(func() { close(release) })
				cancel()
				select {
				case <-stopped:
				case <-time.After(3 * time.Second):
					t.Error("HTTP server did not stop")
				}
			})
			var address string
			select {
			case address = <-started:
			case <-time.After(3 * time.Second):
				t.Fatal("HTTP server did not start")
			}
			requestDone := make(chan error, 1)
			go func() {
				client := &http.Client{Timeout: 2 * time.Second}
				response, err := client.Get("http://" + address + "/ready")
				if err == nil {
					response.Body.Close()
					if response.StatusCode != http.StatusOK {
						err = fmt.Errorf("ready status=%d", response.StatusCode)
					}
				}
				requestDone <- err
			}()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("ready request did not reach the handler")
			}
			cancel()
			if !timeout {
				select {
				case err := <-finished:
					t.Fatalf("shutdown returned before active request finished: %v", err)
				case <-time.After(50 * time.Millisecond):
				}
				releaseOnce.Do(func() { close(release) })
			}
			select {
			case err := <-finished:
				if timeout && !errors.Is(err, context.DeadlineExceeded) || !timeout && err != nil {
					t.Fatalf("shutdown error=%v timeout=%v", err, timeout)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("HTTP shutdown exceeded its deadline")
			}
			if conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
				conn.Close()
				t.Fatal("HTTP listener remains open after shutdown")
			}
			select {
			case err := <-requestDone:
				if timeout && err == nil || !timeout && err != nil {
					t.Fatalf("active request error=%v timeout=%v", err, timeout)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("active connection remained open after shutdown")
			}
			releaseOnce.Do(func() { close(release) })
			<-handlerDone
		})
	}
}

// Run the real CLI in a child process so its flags, signals and exit paths
// cannot alter the test runner's process state.
func TestCLIHelperProcess(t *testing.T) {
	if os.Getenv("FORTI_TEST_CLI_HELPER") != "1" {
		return
	}
	for i, arg := range os.Args {
		if arg == "--" {
			os.Args = append([]string{os.Args[0]}, os.Args[i+1:]...)
			break
		}
	}
	flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
	main()
	os.Exit(0)
}

func cliCommand(args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestCLIHelperProcess$", "--"}, args...)...)
	cmd.Env = append(os.Environ(), "FORTI_TEST_CLI_HELPER=1")
	return cmd
}

func TestCLIVersionAndConfigurationFailure(t *testing.T) {
	out, err := cliCommand("--version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "Forti Intelligence MCP Server version "+mcpserver.ServerVersion) {
		t.Fatalf("version output=%s err=%v", out, err)
	}
	out, err = cliCommand("--config", filepath.Join(t.TempDir(), "missing.yaml")).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "configuration failed") {
		t.Fatalf("configuration failure output=%s err=%v", out, err)
	}
}

func TestCLIStdioAuditsToStderr(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(configPath, []byte("profiles: [{name: faz, product: fortianalyzer, url: 'https://faz.invalid', api_key: test}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := cliCommand("--config", configPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "audit-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if info := session.InitializeResult().ServerInfo; info.Version != mcpserver.ServerVersion || info.Version != "dev" {
		t.Errorf("unexpected MCP version %q", info.Version)
	}
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) == 0 {
		t.Errorf("tool discovery failed: %v", err)
	}
	result, callErr := session.CallTool(ctx, &mcp.CallToolParams{Name: "inventory_status", Arguments: map[string]any{}})
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	if callErr != nil || result.IsError {
		t.Fatalf("stdio call failed: %v, %v", result, callErr)
	}
	calls := 0
	for line := range strings.SplitSeq(stderr.String(), "\n") {
		var record struct {
			ID                               string `json:"audit_id"`
			Method, Tool, Transport, Outcome string
		}
		if json.Unmarshal([]byte(line), &record) == nil && record.Method == "tools/call" {
			calls++
			if record.ID == "" || record.Tool != "inventory_status" || record.Outcome != "ok" || record.Transport != "stdio" {
				t.Errorf("unexpected stdio audit record: %s", line)
			}
		}
	}
	if calls != 1 {
		t.Fatalf("expected one JSON tool audit record on stderr, got %d: %s", calls, &stderr)
	}
}

func TestCLIHTTPStartsAndStopsOnSignal(t *testing.T) {
	t.Run("stdout and syslog", func(t *testing.T) { testCLIHTTPAudit(t, false) })
	t.Run("suppress HTTP stdout", func(t *testing.T) { testCLIHTTPAudit(t, true) })
}

func testCLIHTTPAudit(t *testing.T, suppressStdout bool) {
	t.Helper()
	appliance := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Params []map[string]any `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		results := make([]any, 0, len(request.Params))
		for _, param := range request.Params {
			results = append(results, map[string]any{"url": param["url"], "status": map[string]any{"code": 0, "message": "OK"}, "data": []any{}})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": results})
	}))
	defer appliance.Close()
	collector, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer collector.Close()
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	contents := fmt.Sprintf(`server:
  http_bearer_token: test-token
  audit:
    syslog:
      target: "tcp://%s"
      suppress_http_stdout: %t
      user_header: "X-Authenticated-User"
      system_id: "forti-prod-eu1"
profiles:
  - name: test
    product: fortimanager
    url: %s
    api_key: test-api-key
    allow_insecure_http: true
`, collector.Addr(), suppressStdout, appliance.URL)
	if err := os.WriteFile(configPath, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := cliCommand("--config", configPath, "--transport", "http", "--listen", "127.0.0.1:0", "--log-json")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	started, logsDone := make(chan string, 1), make(chan struct{})
	var logs bytes.Buffer
	go func() {
		defer close(logsDone)
		scanner := bufio.NewScanner(stderr)
		for scanner.Scan() {
			logs.WriteString(scanner.Text() + "\n")
			var record struct {
				Message string `json:"msg"`
				Address string `json:"address"`
			}
			if json.Unmarshal(scanner.Bytes(), &record) == nil && record.Message == "streamable HTTP server listening" {
				started <- record.Address
			}
		}
	}()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	wait, exited := make(chan error, 1), make(chan struct{})
	go func() { defer close(exited); wait <- cmd.Wait() }()
	t.Cleanup(func() {
		select {
		case <-exited:
		default:
			_ = cmd.Process.Kill()
			<-exited
		}
		<-logsDone
	})
	var address string
	select {
	case address = <-started:
	case err := <-wait:
		<-logsDone
		t.Fatalf("CLI exited before listening: %v\n%s", err, logs.String())
	case <-time.After(5 * time.Second):
		t.Fatal("CLI did not start")
	}
	// Keep the probes from leaving an unused pooled connection open during shutdown.
	client := &http.Client{
		Timeout:   time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	deadline := time.Now().Add(5 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		request, _ := http.NewRequest(http.MethodGet, "http://"+address+"/ready", nil)
		request.Header.Set("Authorization", "Bearer test-token")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode == http.StatusOK {
			ready = true
			break
		}
		if response.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("ready status=%d", response.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("CLI inventory never became ready")
	}
	rejected, err := client.Post("http://"+address+"/mcp", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	rejected.Body.Close()
	if rejected.StatusCode != http.StatusUnauthorized {
		t.Fatal("MCP accepted unauthenticated request")
	}
	for _, authorized := range []bool{false, true} {
		request, err := http.NewRequest(http.MethodGet, "http://"+address+"/healthz", nil)
		if err != nil {
			t.Fatal(err)
		}
		if authorized {
			request.Header.Set("Authorization", "Bearer test-token")
		}
		resp, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		if authorized {
			var health struct {
				Ready bool `json:"inventory_ready"`
			}
			if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&health) != nil || !health.Ready {
				t.Errorf("unexpected health response %d %+v", resp.StatusCode, health)
			}
		} else if resp.StatusCode != 401 {
			t.Errorf("unauthenticated health status %d", resp.StatusCode)
		}
		resp.Body.Close()
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+address+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer test-token")
	req.Header.Set("X-Authenticated-User", "alice@example.org")
	req.Header.Set("X-Forwarded-For", "203.0.113.41")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK {
		t.Fatalf("tools/list returned %s", response.Status)
	}
	if err := cmd.Process.Signal(os.Interrupt); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-wait:
		<-logsDone
		if err != nil || !strings.Contains(logs.String(), "HTTP server shutting down gracefully") {
			t.Fatalf("CLI shutdown err=%v\n%s", err, logs.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("CLI did not stop on SIGINT")
	}
	for line := range bytes.Lines(logs.Bytes()) {
		if !json.Valid(line) {
			t.Error("non-JSON HTTP diagnostic")
		}
	}
	if !strings.Contains(logs.String(), `"path":"/mcp"`) {
		t.Error("missing MCP authorization diagnostic")
	}
	if conn, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
		conn.Close()
		t.Fatal("CLI left its HTTP listener open")
	}
	_ = collector.(*net.TCPListener).SetDeadline(time.Now().Add(time.Second))
	conn, err := collector.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	frame, err := io.ReadAll(conn)
	if err != nil {
		t.Fatal(err)
	}
	envelope, payload, ok := strings.Cut(string(frame), " mcp-audit - ")
	fields := strings.Fields(envelope)
	// The byte count, priority/version and timestamp precede the syslog hostname.
	if !ok || len(fields) != 6 || fields[3] != "127.0.0.1" {
		t.Fatalf("expected the MCP listener IP in the syslog hostname, got %q", envelope)
	}
	if bytes.Contains(frame, []byte("test-token")) || bytes.Contains(frame, []byte("203.0.113.41")) {
		t.Fatalf("unselected HTTP header value in syslog: %q", frame)
	}
	payload, ok = strings.CutPrefix(payload, "\xEF\xBB\xBF")
	if !ok {
		t.Fatal("syslog MSG missing UTF-8 byte order mark")
	}
	var forwarded map[string]any
	if err := json.Unmarshal([]byte(payload), &forwarded); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"method": "tools/list", "transport": "http", "outcome": "ok",
		"user": "alice@example.org", "system_id": "forti-prod-eu1",
	} {
		if forwarded[key] != want {
			t.Errorf("syslog %s = %v, want %q", key, forwarded[key], want)
		}
	}
	if suppressStdout {
		if stdout.Len() != 0 {
			t.Fatalf("expected empty stdout, got %q", &stdout)
		}
		return
	}
	delete(forwarded, "user")
	delete(forwarded, "system_id")
	var local map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &local); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(local, forwarded) {
		t.Fatalf("stdout = %v, want base audit fields %v", local, forwarded)
	}
}

func TestCLIRejectsEmptyProfiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.yaml")
	if err := os.WriteFile(path, []byte("profiles: []\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out, err := cliCommand("--config", path).CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.Contains(string(out), "no FortiManager or FortiAnalyzer profiles") {
		t.Fatalf("err=%v output=%s", err, out)
	}
}

func TestShutdownDeadlineAndSecondSignal(t *testing.T) {
	force := make(chan os.Signal, 1)
	if got := shutdownExitCode(force, 0); got != 1 {
		t.Errorf("deadline exit=%d", got)
	}
	force <- os.Interrupt
	if got := shutdownExitCode(force, time.Second); got != 130 {
		t.Errorf("interrupt exit=%d", got)
	}
}

func TestCLIValidateDiscoveredConfiguration(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".config", "forti-intelligence", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	contents := `profiles:
 - {name: first, product: fortimanager, url: 'https://first.invalid', api_key: synthetic-only}
 - {name: selected, product: fortimanager, default: true, url: 'https://second.invalid', api_key: synthetic-only}
`
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (string, error) {
		cmd := cliCommand(append([]string{"--check-config"}, args...)...)
		cmd.Env = append(cmd.Env, "HOME="+home, "FORTI_INTELLIGENCE_CONFIG=")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run()
	if err != nil || !strings.Contains(out, path) || !strings.Contains(out, "profile=selected product=fortimanager default=true") || !strings.Contains(out, "configuration valid") || strings.Contains(out, "inventory refresh") || strings.Contains(out, "synthetic-only") {
		t.Fatalf("validation failed: %v %s", err, out)
	}
	for _, args := range [][]string{{"--transport", "http", "--listen", "0.0.0.0:8080"}, {"--transport", "http", "--listen", "localhost"}, {"--transport", "http", "--listen", "127.0.0.1:65536"}, {"--transport", "http", "--listen", "localhost:"}, {"--transport", "invalid"}, {"--config", filepath.Join(home, "missing")}} {
		out, err := run(args...)
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || strings.Contains(out, "configuration valid") {
			t.Errorf("validation %v: %v %s", args, err, out)
		}
	}
}

func TestCLIRejectsUnreadableProfileCAOffline(t *testing.T) {
	dir := t.TempDir()
	ca := filepath.Join(dir, "profile.pem")
	cfg := filepath.Join(dir, "config.yaml")
	for _, product := range []string{"fortimanager", "fortianalyzer"} {
		for _, file := range []string{ca + ".missing", ca} {
			if err := os.WriteFile(ca, []byte("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n"), 0600); err != nil {
				t.Fatal(err)
			}
			contents := fmt.Sprintf("profiles: [{name: lab, product: %s, url: 'https://lab.invalid', api_key: synthetic, ca_file: '%s'}]\n", product, file)
			if err := os.WriteFile(cfg, []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"--check-config"}, nil} {
				out, err := cliCommand(append([]string{"--config", cfg, "--log-json"}, args...)...).CombinedOutput()
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 2 || !bytes.Contains(out, []byte("ca_file")) || bytes.Contains(out, []byte("configuration valid")) {
					t.Errorf("%s %v %s: %v", product, args, filepath.Base(file), err)
				}
				for line := range bytes.Lines(out) {
					if !json.Valid(line) {
						t.Error("non-JSON configuration diagnostic")
					}
				}
			}
		}
	}
}

func TestCLIJSONBackgroundDiagnostics(t *testing.T) {
	var slow sync.Once
	appliance := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct{ Params []struct{ URL string } }
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
			return
		}
		var results []any
		for _, p := range request.Params {
			if strings.Contains(p.URL, "webfilter/profile") {
				slow.Do(func() { time.Sleep(5100 * time.Millisecond) })
			}
			results = append(results, map[string]any{"url": p.URL, "status": map[string]any{"code": 0}, "data": []any{}})
		}
		json.NewEncoder(w).Encode(map[string]any{"result": results})
	}))
	defer appliance.Close()
	cfg := filepath.Join(t.TempDir(), "test.yaml")
	contents := fmt.Sprintf("profiles: [{name: fmg, product: fortimanager, url: '%s', api_key: synthetic, allow_insecure_http: true, adoms: [test-adom-one]}]\n", appliance.URL)
	if err := os.WriteFile(cfg, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := cliCommand("--config", cfg, "--log-json")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "log-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, callErr := session.CallTool(ctx, &mcp.CallToolParams{Name: "check_web_filter", Arguments: map[string]any{"profile": "fmg", "adom": "test-adom-one", "url": "https://test.invalid"}})
	if err := session.Close(); err != nil || callErr != nil {
		t.Fatalf("call=%v close=%v", callErr, err)
	}
	var web, background bool
	for line := range bytes.Lines(stderr.Bytes()) {
		var record struct {
			Msg        string
			Background bool
		}
		if json.Unmarshal(line, &record) != nil {
			t.Error("non-JSON diagnostic")
			continue
		}
		web = web || record.Msg == "web filter configuration loaded"
		background = background || record.Msg == "slow Fortinet request" && record.Background
	}
	if !web || !background {
		t.Errorf("missing JSON load or background request: web=%t slow=%t", web, background)
	}
}

func TestCLIHealthcheckJSONFailure(t *testing.T) {
	out, err := cliCommand("--log-json", "--healthcheck", "://invalid?ignore=private-marker").CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 || !json.Valid(out) || bytes.Contains(out, []byte("private-marker")) {
		t.Error("failed probe should return status 1 and one JSON diagnostic without the supplied URL")
	}
}
