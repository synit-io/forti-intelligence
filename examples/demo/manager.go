package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

var unavailable = errors.New("outside the synthetic demo")

type manager struct {
	sessions []connection
}

func (manager) Name() string { return "fmg" }
func (manager) Close() error { return nil }

func (m manager) Read(ctx context.Context, resource string, _ map[string]any) (any, error) {
	const table = "/pm/config/adom/" + adom + "/obj/firewall/address"
	addresses, err := m.ListAddresses(ctx, adom)
	if err != nil {
		return nil, err
	}
	if resource == table {
		return addresses, nil
	}
	for _, addr := range addresses {
		if resource == table+"/"+addr.Name {
			return addr, nil
		}
	}
	return nil, unavailable
}

func (manager) PackageStatusBatch(_ context.Context, scope string, targets []fortinet.PackageMember) (map[string]fortinet.PackageStatus, error) {
	out := make(map[string]fortinet.PackageStatus)
	for _, target := range targets {
		pkg := map[string]string{branch: "branch-policy", core: "core-policy"}[target.Device]
		if scope != adom || target.VDOM != "root" || pkg == "" {
			return nil, unavailable
		}
		out[target.Device+"/root"] = fortinet.PackageStatus{Device: target.Device, VDOM: "root", Package: pkg, Status: "installed"}
	}
	return out, nil
}

// These device answers are independent of the FortiManager policy evaluator.
// A lookup predicts a match even for a flow that never reached this device.
func (manager) PolicyLookup(_ context.Context, scope, device, vdom string, q fortinet.PolicyLookupRequest) (fortinet.ProxyResult, error) {
	if scope != adom || vdom != "root" || q.DestinationIP != serverIP || q.DestinationPort != 443 || q.Protocol != "tcp" {
		return fortinet.ProxyResult{}, unavailable
	}
	var id json.Number
	switch {
	case device == branch && q.SourceInterface == "lan" && (q.SourceIP == clientA || q.SourceIP == clientB):
		id = "44"
	case device == core && q.SourceInterface == "transit" && q.SourceIP == clientA:
		id = "8"
	case device == core && q.SourceInterface == "transit" && (q.SourceIP == branchIP || q.SourceIP == clientB):
		id = "9"
	default:
		return fortinet.ProxyResult{}, unavailable
	}
	return fortinet.ProxyResult{ADOM: scope, Device: device, VDOM: vdom, Data: map[string]any{"policyid": id}}, nil
}

func (m manager) ProxyGet(_ context.Context, scope, device, vdom, resource string) (fortinet.ProxyResult, error) {
	u, err := url.ParseRequestURI(resource)
	if err != nil || scope != adom || vdom != "root" || (device != branch && device != core) {
		return fortinet.ProxyResult{}, unavailable
	}
	rows := []any{}
	switch u.Path {
	case "/api/v2/monitor/firewall/session":
		// The core denies both attempts. Only the branch has sessions.
		if device == branch {
			filter := u.Query()
			for _, flow := range m.sessions {
				if src := filter.Get("source"); src != "" && src != flow.client {
					continue
				}
				if port := filter.Get("sourceport"); port != "" && port != strconv.Itoa(flow.port) {
					continue
				}
				rows = append(rows, map[string]any{
					"vdom": vdom, "src": flow.client, "sport": flow.port, "dst": serverIP, "dport": 443, "proto": 6,
					"policyid": 44, "snat": branchIP, "snat_port": flow.translatedPort,
				})
			}
		}
	case "/api/v2/monitor/router/ipv4":
		prefix, gateway := "10.1.0.0/24", branchIP
		if device == branch {
			prefix, gateway = "10.30.0.0/24", coreIP
		}
		rows = append(rows, map[string]any{
			"ip_mask": prefix, "gateway": gateway, "interface": "transit", "vrf": 0,
			"type": "static", "distance": 10, "metric": 0, "priority": 0,
		})
	default:
		return fortinet.ProxyResult{}, unavailable
	}
	return fortinet.ProxyResult{ADOM: scope, Device: device, VDOM: vdom, Resource: resource, Data: rows}, nil
}
