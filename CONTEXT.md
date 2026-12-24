# Fortinet traffic investigation

These terms describe the scope of traffic evidence in Forti Intelligence.

## Language

**Connected ownership candidate**: A scoped FortiGate interface whose configured network contains an IP address. It is not proof of endpoint ownership, ingress, forwarding, reachability, or policy permission; overlapping networks can have multiple candidates.
_Avoid_: unique owner, route owner

**Interface scope**: The profile, ADOM, FortiGate, VDOM, and interface identifying one network attachment. Include the routing instance (VRF) when comparing forwarding decisions. Identical names in different scopes describe different attachments.

**Zone membership**: An interface's membership in a named policy zone within its FortiGate and VDOM. Equal zone names on different devices do not establish adjacency.

**Egress alternative** means one outgoing interface with its optional gateway, address family and VRF. A gatewayless tunnel remains a separate choice.

**Learned-from peer** means the BGP neighbor identified as the source of a discovered path. Its address can differ from the next hop. Match the address family, VRF and device scope before joining peer state.

**BGP selection** means the path monitor explicitly marked a path as best. An **active route** is a routing table entry for the prefix in that VRF. Reception before policy, BGP selection, installation and advertisement to a particular peer each require separate evidence.

**Local traffic candidate** means that the routed destination (`local_in`) or source (`local_out`) matches a firewall interface address in scope. Check possible translation and local access separately. A **local-in rule candidate** matches the conditions the server could evaluate for an inbound request. It cannot establish that the service was listening or that a packet arrived.

**Inspection event** records a security engine’s action on traffic. A matching session, rule, time and endpoints support a link to a traffic log. The current profile describes configuration and can change after the event.

**Reported translation** means the fields a verified current session or a scoped incident log supplies. A missing session field carried forward unchanged is an assumption. Historical reconstruction stops when a translated endpoint is incomplete.

**Observed egress** is the outgoing interface reported by a matching session. An SD-WAN preference describes configuration and a probe describes one target. Neither establishes which member carried a connection.

**IPsec phase-2 selector** describes which local and remote addresses, ports and protocol the tunnel is configured to carry. A matching name links it to a reported security association. An active association alone cannot establish that a specific packet crossed the tunnel.

**Device revision** identifies a stored version of one device’s configuration. Its ID and timestamp cannot establish which rules changed or when a package was installed.

**Package target**: A policy package's assignment to a device and, where specified, a VDOM. Assignment does not prove installation or synchronization.
