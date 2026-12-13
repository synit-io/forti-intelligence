package inventory

import "github.com/synit-io/forti-intelligence/internal/fortinet"

// RoutingInstance filters configured forwarding evidence. VRFs are local to a device VDOM. Never rank two instances as
// competing routes or mutate the shared inventory while selecting one.
func RoutingInstance(d fortinet.Device, selected *int) (fortinet.Device, map[string]bool) {
	type key struct{ vdom, name string }
	byInterface := map[key]int{}
	first := map[string]int{}
	ambiguous := map[string]bool{}
	add := func(vdom string, id int) {
		if prev, ok := first[vdom]; ok && prev != id && selected == nil {
			ambiguous[vdom] = true
		}
		first[vdom] = id
	}
	for _, i := range d.Interfaces {
		v := firstNonEmptyVDOM(i.VDOM)
		byInterface[key{v, i.Name}] = i.VRF
		add(v, i.VRF)
	}
	// A zone can span routing instances. Only members in the selected
	// instance can support the route, even when it declares an explicit VRF.
	routeInScope := func(r fortinet.Route) bool {
		v := firstNonEmptyVDOM(r.VDOM)
		zone := r.SDWANZone
		if zone == "" {
			zone = r.Interface
		}
		members := SDWANZoneMembers(d, v, zone)
		if len(members) > 0 {
			for _, m := range members {
				id := byInterface[key{v, m.Interface}]
				if (r.VRF == nil || *r.VRF == id) && (selected == nil || *selected == id) {
					return true
				}
			}
			return false
		}
		id := byInterface[key{v, r.Interface}]
		if r.VRF != nil {
			id = *r.VRF
		}
		add(v, id)
		return selected == nil || *selected == id
	}
	routes := make([]fortinet.Route, 0, len(d.Routes))
	for _, r := range d.Routes {
		if routeInScope(r) {
			routes = append(routes, r)
		}
	}
	if selected == nil && len(ambiguous) == 0 && len(routes) == len(d.Routes) {
		return d, nil
	}
	keep := func(v string, id int) bool {
		return !ambiguous[firstNonEmptyVDOM(v)] && (selected == nil || *selected == id)
	}
	scoped := d
	scoped.Interfaces = nil
	scoped.Routes = nil
	scoped.PolicyRoutes = nil
	scoped.SDWAN = nil
	for _, i := range d.Interfaces {
		if keep(i.VDOM, i.VRF) {
			scoped.Interfaces = append(scoped.Interfaces, i)
		}
	}
	for _, r := range routes {
		if !ambiguous[firstNonEmptyVDOM(r.VDOM)] {
			scoped.Routes = append(scoped.Routes, r)
		}
	}
	for _, r := range d.PolicyRoutes {
		if r.Action == "deny" || keep(r.VDOM, byInterface[key{firstNonEmptyVDOM(r.VDOM), r.OutputDevice}]) {
			scoped.PolicyRoutes = append(scoped.PolicyRoutes, r)
		}
	}
	for _, cfg := range d.SDWAN {
		members := cfg.Members
		cfg.Members = nil
		for _, m := range members {
			if keep(cfg.VDOM, byInterface[key{firstNonEmptyVDOM(cfg.VDOM), m.Interface}]) {
				cfg.Members = append(cfg.Members, m)
			}
		}
		scoped.SDWAN = append(scoped.SDWAN, cfg)
	}
	return scoped, ambiguous
}
