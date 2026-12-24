package main

import (
	"context"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
)

const (
	adom     = "test-adom-primary"
	logADOM  = "test-adom-logs"
	branch   = "Branch-FW"
	core     = "Core-FW"
	branchIP = "172.16.0.1"
	coreIP   = "172.16.0.2"
	clientA  = "10.1.0.10"
	clientB  = "10.1.0.11"
	serverIP = "10.30.0.20"
)

type connection struct {
	client               string
	port, translatedPort int
}

func connections() []connection {
	return []connection{{clientA, 54321, 45000}, {clientB, 54322, 45001}}
}

func (manager) ListADOMs(context.Context) ([]fortinet.ADOM, error) {
	return []fortinet.ADOM{{Name: adom}}, nil
}

func (manager) ListDevices(context.Context, string) ([]fortinet.Device, error) {
	return []fortinet.Device{
		{Name: branch, Serial: "DEMO-BRANCH", ADOM: adom, Profile: "fmg", VDOMs: []string{"root"}},
		{Name: core, Serial: "DEMO-CORE", ADOM: adom, Profile: "fmg", VDOMs: []string{"root"}},
	}, nil
}

func (manager) ListInterfaces(_ context.Context, _, device string) ([]fortinet.Interface, error) {
	switch device {
	case branch:
		return []fortinet.Interface{
			{Name: "lan", IP: "10.1.0.1", Networks: []string{"10.1.0.0/24"}, VDOM: "root"},
			{Name: "transit", IP: branchIP, Networks: []string{"172.16.0.0/30"}, VDOM: "root"},
		}, nil
	case core:
		return []fortinet.Interface{
			{Name: "transit", IP: coreIP, Networks: []string{"172.16.0.0/30"}, VDOM: "root"},
			{Name: "servers", IP: "10.30.0.1", Networks: []string{"10.30.0.0/24"}, VDOM: "root"},
		}, nil
	}
	return nil, unavailable
}

func (manager) ListRoutesBatch(_ context.Context, _ string, targets []fortinet.RouteTarget) (map[string]fortinet.RouteBatchResult, error) {
	out := make(map[string]fortinet.RouteBatchResult)
	for _, target := range targets {
		route := fortinet.Route{Family: "ipv4", VDOM: "root", SeqNum: 1, Interface: "transit", Distance: 10, Status: "enable"}
		switch target.Device {
		case branch:
			route.Destination, route.Gateway = "10.30.0.0/24", coreIP
		case core:
			route.Destination, route.Gateway = "10.1.0.0/24", branchIP
		default:
			return nil, unavailable
		}
		out[target.Device] = fortinet.RouteBatchResult{Routes: []fortinet.Route{route}, StaticOK: true, PolicyOK: true, SDWANOK: true}
	}
	return out, nil
}

func (manager) ListPolicyPackages(context.Context, string) ([]fortinet.PolicyPackage, error) {
	return []fortinet.PolicyPackage{
		{Name: "branch-policy", Members: []fortinet.PackageMember{{Device: branch, VDOM: "root"}}},
		{Name: "core-policy", Members: []fortinet.PackageMember{{Device: core, VDOM: "root"}}},
	}, nil
}

func (manager) ListPolicies(_ context.Context, _, pkg string) ([]fortinet.FirewallPolicy, error) {
	switch pkg {
	case "branch-policy":
		return []fortinet.FirewallPolicy{
			{PolicyID: 44, Sequence: 1, Name: "Application access", Status: "enable", Action: "accept",
				SourceInterfaces: []string{"lan"}, DestinationInterfaces: []string{"transit"},
				SourceAddresses: []string{"branch-clients"}, DestinationAddresses: []string{"app-server"}, Services: []string{"HTTPS"},
				Raw: map[string]any{"nat": "enable", "ippool": "disable"}},
			{PolicyID: 45, Sequence: 2, Name: "Default deny", Status: "enable", Action: "deny",
				SourceInterfaces: []string{"lan"}, DestinationInterfaces: []string{"transit"},
				SourceAddresses: []string{"all"}, DestinationAddresses: []string{"all"}, Services: []string{"ALL"}},
		}, nil
	case "core-policy":
		return []fortinet.FirewallPolicy{
			{PolicyID: 8, Sequence: 1, Name: "Approved client", Status: "enable", Action: "accept",
				SourceInterfaces: []string{"transit"}, DestinationInterfaces: []string{"servers"},
				SourceAddresses: []string{"client-a"}, DestinationAddresses: []string{"app-server"}, Services: []string{"HTTPS"},
				Raw: map[string]any{"nat": "disable"}},
			{PolicyID: 9, Sequence: 2, Name: "Protect application", Status: "enable", Action: "deny",
				SourceInterfaces: []string{"transit"}, DestinationInterfaces: []string{"servers"},
				SourceAddresses: []string{"all"}, DestinationAddresses: []string{"app-server"}, Services: []string{"ALL"}},
		}, nil
	}
	return nil, unavailable
}

func (manager) ListAddresses(context.Context, string) ([]fortinet.AddressObject, error) {
	return []fortinet.AddressObject{
		{Name: "branch-clients", Subnet: "10.1.0.0/24"},
		{Name: "client-a", Subnet: clientA + "/32"},
		{Name: "app-server", Subnet: serverIP + "/32"},
	}, nil
}

func (manager) ListServices(context.Context, string) ([]fortinet.ServiceObject, error) {
	return []fortinet.ServiceObject{{Name: "HTTPS", TCPPortRange: "443"}}, nil
}

func (manager) ListDeviceGroups(context.Context, string) ([]fortinet.DeviceGroup, error) {
	return nil, nil
}

func (manager) ListIPv6Policies(context.Context, string, string) ([]fortinet.FirewallPolicy, error) {
	return nil, nil
}
