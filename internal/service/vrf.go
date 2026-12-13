package service

import (
	"fmt"
	"slices"

	"github.com/synit-io/forti-intelligence/internal/fortinet"
	"github.com/synit-io/forti-intelligence/internal/inventory"
)

func routeInventory(snapshot inventory.Snapshot, input RouteLookupInput) (inventory.Snapshot, []string) {
	snapshot.Devices = slices.Clone(snapshot.Devices)
	var warnings []string
	for i, d := range snapshot.Devices {
		scoped, mixed := inventory.RoutingInstance(d, input.VRF)
		snapshot.Devices[i] = scoped
		if input.Profile != "" && d.Profile != input.Profile || input.ADOM != "" && d.ADOM != input.ADOM || input.Device != "" && d.Name != input.Device {
			continue
		}
		for v := range mixed {
			if input.VDOM == "" || input.VDOM == v {
				warnings = append(warnings, fmt.Sprintf("Multiple configured VRFs on %s/%s/%s/%s. Specify vrf to select one routing instance.", d.Profile, d.ADOM, d.Name, v))
			}
		}
	}
	slices.Sort(warnings)
	return snapshot, warnings
}

func deviceVRF(d fortinet.Device, vdom string) int {
	for _, iface := range d.Interfaces {
		if routeVDOM(iface.VDOM) == vdom {
			return iface.VRF
		}
	}
	for _, r := range d.Routes {
		if routeVDOM(r.VDOM) == vdom && r.VRF != nil {
			return *r.VRF
		}
	}
	return 0
}
