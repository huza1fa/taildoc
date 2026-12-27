// Package tighten compares access rules with observed network flows and
// proposes rules that keep the traffic seen while dropping access nobody used.
//
// It only ever narrows: every proposed rule is a subset of an existing one.
// Rules the local evaluator cannot fully judge are carried over unchanged.
package tighten

import (
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"tailscale.com/client/tailscale/v2"

	"github.com/huza1fa/taildoc/internal/diff"
	"github.com/huza1fa/taildoc/internal/policy"
	"github.com/huza1fa/taildoc/internal/tailnet"
)

const (
	// Ports from here up are normally picked by the client's operating system.
	ephemeralStart = 32768
	// Beyond this many ports, a pair keeps the rule's own ports. Listing dozens
	// of dynamic ports would describe the past rather than what the app needs.
	maxPorts = 20
	// maxSamples bounds the examples kept for notes.
	maxSamples = 5
)

var tailscaleRanges = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("fd7a:115c:a1e0::/48"),
}

// atom is one source and one destination of a rule, so that a match identifies
// exactly which selectors were used.
type atom struct {
	rule             int
	src, dst, ports  string // dst has no ports; ports is "*" for modern grants
	grant            *tailnet.Grant
	wildcardPriority int
}

type pairKey struct{ src, dst, proto string }

// usage is the traffic one atom carried between two endpoints.
type usage struct {
	ports map[int]bool
	wide  bool // more than maxPorts ports: keep the rule's own ports
}

type stateKey struct {
	pairKey
	interval int
}

// Analyzer aggregates flow logs as they stream in. Memory grows with distinct
// connections, not with log volume.
type Analyzer struct {
	source  *tailnet.Tailnet // as collected, never modified
	rules   []*tailnet.Grant // the policy's rules, or the implied allow-all
	kept    map[int]string   // rules carried over unchanged, with the reason
	atoms   map[*tailnet.Grant]*atom
	narrow  *tailnet.Tailnet // evaluates atoms only
	keepers *tailnet.Tailnet // evaluates kept rules only

	endpoints map[netip.Addr]*tailnet.Device
	byKey     map[string]*tailnet.Device
	nodeIDs   map[string]bool
	intervals [][2]int
	matches   map[stateKey][]*atom
	keptState map[stateKey]bool

	used      map[*atom]map[pairKey]*usage
	touched   map[int]bool // rules matching traffic, even if another rule got the credit
	exitSeen  bool
	records   int
	reporting map[string]bool
	first     time.Time
	last      time.Time
	ambiguous map[string]bool
	unmatched map[string]bool
	unreadable,
	underKept int
	strangers map[string]bool // Tailscale addresses missing from the inventory
}

// NewAnalyzer prepares t's rules for comparison. t is not modified.
func NewAnalyzer(t *tailnet.Tailnet) *Analyzer {
	a := &Analyzer{
		source: t, kept: map[int]string{}, atoms: map[*tailnet.Grant]*atom{},
		endpoints: map[netip.Addr]*tailnet.Device{}, byKey: map[string]*tailnet.Device{}, nodeIDs: map[string]bool{},
		matches: map[stateKey][]*atom{}, keptState: map[stateKey]bool{},
		used: map[*atom]map[pairKey]*usage{}, touched: map[int]bool{}, reporting: map[string]bool{},
		ambiguous: map[string]bool{}, unmatched: map[string]bool{}, strangers: map[string]bool{},
	}
	if !t.HasAccessRules && len(t.Grants) == 0 {
		// Spell out Tailscale's default so it can be narrowed like any rule.
		a.rules = []*tailnet.Grant{{Sources: []string{"*"}, Destinations: []string{"*"}, IP: []string{"*"}}}
	}
	for _, g := range t.Grants {
		if g != nil {
			a.rules = append(a.rules, g)
		}
	}
	narrow, keepers := *t, *t
	narrow.HasAccessRules, keepers.HasAccessRules = true, true
	narrow.Grants, keepers.Grants = nil, nil
	narrow.Devices = append([]*tailnet.Device(nil), t.Devices...)
	for i, g := range a.rules {
		if reason := unsupported(t, g); reason != "" {
			a.kept[i] = reason
			keepers.Grants = append(keepers.Grants, g)
			continue
		}
		for _, dst := range g.Destinations {
			host, ports, _ := policy.SplitDestination(dst)
			for _, src := range g.Sources {
				single := *g
				single.Sources, single.Destinations = []string{src}, []string{dst}
				at := &atom{rule: i, src: src, dst: host, ports: ports, grant: &single}
				at.wildcardPriority = breadth(at)
				a.atoms[&single] = at
				narrow.Grants = append(narrow.Grants, &single)
			}
		}
	}
	a.narrow, a.keepers = &narrow, &keepers
	a.intervals = diff.PortIntervals(a.narrow, a.keepers)
	for _, d := range t.Devices {
		if d == nil {
			continue
		}
		for _, address := range d.Addresses {
			if ip, err := netip.ParseAddr(address); err == nil {
				a.endpoints[ip.Unmap()] = d
				a.byKey[address] = d
			}
		}
		if d.NodeID != "" {
			a.nodeIDs[d.NodeID] = true
		}
	}
	return a
}

// unsupported returns why a rule cannot be narrowed, or "" if it can.
func unsupported(t *tailnet.Tailnet, g *tailnet.Grant) string {
	posture := g.SrcPosture
	if posture == nil {
		posture = t.DefaultSrcPosture
	}
	switch {
	case len(g.IP) == 0 && !g.Legacy:
		return "it grants application capabilities, which flow logs do not show"
	case len(posture) > 0:
		return "it depends on device posture"
	case len(g.Via) > 0:
		return "it depends on routing through specific devices"
	case len(g.Sources) == 0 || len(g.Destinations) == 0:
		return "it has no sources or destinations"
	}
	for _, dst := range g.Destinations {
		host, ports, ok := policy.SplitDestination(dst)
		if !ok || (!g.Legacy && ports != "*") {
			return "destination " + dst + " is not supported"
		}
		if host == "autogroup:internet" {
			return "flow logs do not identify exit node destinations"
		}
	}
	// Try each selector alone against an ordinary device, opposite a wildcard
	// that always matches. One left undecided is a kind taildoc cannot evaluate.
	const probeIP = "100.64.0.1"
	probe := *t
	probe.HasAccessRules = true
	probe.Devices = append([]*tailnet.Device{{Addresses: []string{probeIP}}}, t.Devices...)
	undecided := func(src, dst string) string {
		single := *g
		single.Sources, single.Destinations = []string{src}, []string{dst}
		probe.Grants = []*tailnet.Grant{&single}
		res := policy.Evaluate(&probe, policy.Request{SourceIPs: []string{probeIP}, DestIPs: []string{probeIP}})
		if res.Indeterminate {
			return "taildoc cannot evaluate " + res.Unsupported[0].Selector
		}
		return ""
	}
	for _, src := range append([]string{"*"}, g.Sources...) {
		if reason := undecided(src, "*"); reason != "" {
			return reason
		}
	}
	for _, dst := range g.Destinations {
		if reason := undecided("*", dst); reason != "" {
			return reason
		}
	}
	return ""
}

// breadth ranks atoms so traffic is credited to the most specific rule. A broad
// rule whose traffic is all covered elsewhere then shows up as redundant.
func breadth(a *atom) int {
	n := 0
	if a.dst == "*" {
		n += 4
	}
	if a.src == "*" {
		n += 2
	}
	for _, entry := range networkEntries(a.grant, a.ports) {
		if entry == "*" || strings.HasSuffix(entry, ":*") {
			n++
			break
		}
	}
	return n
}

// Add records one flow log. Its signature matches the SDK's stream handler.
func (a *Analyzer) Add(log tailscale.NetworkFlowLog) error {
	a.records++
	if a.nodeIDs[log.NodeID] {
		a.reporting[log.NodeID] = true
	}
	// The server's clock, because node clocks can be wrong.
	when := log.Logged
	if when.IsZero() {
		when = log.Start
	}
	if !when.IsZero() {
		if a.first.IsZero() || when.Before(a.first) {
			a.first = when
		}
		if when.After(a.last) {
			a.last = when
		}
	}
	a.exitSeen = a.exitSeen || len(log.ExitTraffic) > 0
	for _, traffic := range [][]tailscale.TrafficStats{log.VirtualTraffic, log.SubnetTraffic} {
		for _, s := range traffic {
			a.addTraffic(s)
		}
	}
	return nil
}

func (a *Analyzer) addTraffic(s tailscale.TrafficStats) {
	x, errX := netip.ParseAddrPort(s.Src)
	y, errY := netip.ParseAddrPort(s.Dst)
	proto := protocolName(s.Proto)
	if errX != nil || errY != nil || proto == "" {
		a.unreadable++
		return
	}
	xKey, yKey := a.endpoint(x.Addr()), a.endpoint(y.Addr())
	if a.byKey[xKey] == a.byKey[yKey] {
		return // a device talking to itself needs no rule
	}
	xPort, yPort := int(x.Port()), int(y.Port())
	if !hasPorts(proto) {
		xPort, yPort = -1, -1
	}

	// A log's src is the node that wrote it, not whoever opened the connection,
	// and both ends write one. Work out the direction from what the policy
	// permits, then from which side has a client-style port.
	forward := a.match(pairKey{xKey, yKey, proto}, yPort)
	reverse := a.match(pairKey{yKey, xKey, proto}, xPort)
	if len(forward) > 0 && len(reverse) > 0 && hasPorts(proto) {
		switch xEphemeral, yEphemeral := xPort >= ephemeralStart, yPort >= ephemeralStart; {
		case xEphemeral && !yEphemeral:
			reverse = nil
		case yEphemeral && !xEphemeral:
			forward = nil
		default:
			// Keep both: wrongly keeping access is safer than breaking it.
			a.ambiguous[pairLabel(a, xKey, yKey, proto)] = true
		}
	}
	if len(forward) == 0 && len(reverse) == 0 {
		if a.keptAllows(pairKey{xKey, yKey, proto}, yPort) || a.keptAllows(pairKey{yKey, xKey, proto}, xPort) {
			a.underKept++
			return
		}
		a.unmatched[pairLabel(a, xKey, yKey, proto)] = true
		return
	}
	a.credit(forward, pairKey{xKey, yKey, proto}, yPort)
	a.credit(reverse, pairKey{yKey, xKey, proto}, xPort)
}

// endpoint returns a stable key for an address, registering addresses that are
// not in the inventory so policy can still be evaluated for them.
func (a *Analyzer) endpoint(ip netip.Addr) string {
	ip = ip.Unmap()
	d := a.endpoints[ip]
	if d == nil {
		d = &tailnet.Device{Addresses: []string{ip.String()}}
		a.endpoints[ip] = d
		a.byKey[ip.String()] = d
		for _, r := range tailscaleRanges {
			if r.Contains(ip) {
				// A removed device or a Tailscale Service. Wildcards cover it, so
				// the evaluator has to know the address belongs to the tailnet.
				a.narrow.Devices = append(a.narrow.Devices, d)
				a.strangers[ip.String()] = true
			}
		}
	}
	return d.Addresses[0]
}

// match returns the atoms permitting a connection, cached per port interval
// because every port between two rule boundaries gets the same answer.
func (a *Analyzer) match(p pairKey, port int) []*atom {
	key := stateKey{p, a.interval(port)}
	if found, ok := a.matches[key]; ok {
		return found
	}
	var found []*atom
	res := policy.Evaluate(a.narrow, a.request(p, port))
	for _, m := range res.Matches {
		found = append(found, a.atoms[m.Grant])
	}
	if res.Indeterminate {
		a.keepUndecided(p, port)
	}
	a.matches[key] = found
	return found
}

// keepUndecided stops rules from being narrowed when their selectors turn out to
// be unknown for real traffic, such as a role selector for an unlisted user.
func (a *Analyzer) keepUndecided(p pairKey, port int) {
	single := *a.narrow
	for grant, at := range a.atoms {
		if _, kept := a.kept[at.rule]; kept {
			continue
		}
		single.Grants = []*tailnet.Grant{grant}
		if res := policy.Evaluate(&single, a.request(p, port)); res.Indeterminate {
			a.kept[at.rule] = "taildoc cannot evaluate " + res.Unsupported[0].Selector + " for some of the traffic seen"
			a.keepers.Grants = append(a.keepers.Grants, a.rules[at.rule])
			clear(a.keptState)
		}
	}
}

func (a *Analyzer) keptAllows(p pairKey, port int) bool {
	key := stateKey{p, a.interval(port)}
	if allowed, ok := a.keptState[key]; ok {
		return allowed
	}
	res := policy.Evaluate(a.keepers, a.request(p, port))
	allowed := res.Allowed || res.Indeterminate
	a.keptState[key] = allowed
	return allowed
}

func (a *Analyzer) request(p pairKey, port int) policy.Request {
	want := ""
	if port >= 0 {
		want = strconv.Itoa(port)
	}
	return policy.Between(a.byKey[p.src], a.byKey[p.dst], want, p.proto)
}

func (a *Analyzer) interval(port int) int {
	if port < 0 {
		return -1
	}
	return sort.Search(len(a.intervals), func(i int) bool { return a.intervals[i][1] >= port })
}

// credit records a connection against its most specific matching atom.
func (a *Analyzer) credit(atoms []*atom, p pairKey, port int) {
	if len(atoms) == 0 {
		return
	}
	best := atoms[0]
	for _, at := range atoms {
		a.touched[at.rule] = true
		if at.wildcardPriority < best.wildcardPriority {
			best = at
		}
	}
	if a.used[best] == nil {
		a.used[best] = map[pairKey]*usage{}
	}
	u := a.used[best][p]
	if u == nil {
		u = &usage{ports: map[int]bool{}}
		a.used[best][p] = u
	}
	if u.ports[port] || u.wide {
		return
	}
	if len(u.ports) == maxPorts {
		u.wide = true
		return
	}
	u.ports[port] = true
}

func (a *Analyzer) name(key string) string {
	d := a.byKey[key]
	switch {
	case d == nil:
		return key
	case d.Hostname != "":
		return d.Hostname
	case d.Name != "":
		return d.Name
	}
	return key
}

func pairLabel(a *Analyzer, x, y, proto string) string {
	names := []string{a.name(x), a.name(y)}
	sort.Strings(names)
	return names[0] + " and " + names[1] + " (" + proto + ")"
}

func hasPorts(proto string) bool { return proto == "tcp" || proto == "udp" || proto == "sctp" }

func protocolName(n int) string {
	switch n {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "ipv6-icmp"
	case 132:
		return "sctp"
	}
	if n < 1 || n > 255 {
		return ""
	}
	return strconv.Itoa(n)
}

// networkEntries expresses a rule's ports as grant ip entries. Legacy rules
// keep their ports in the destination instead.
func networkEntries(g *tailnet.Grant, ports string) []string {
	if !g.Legacy || len(g.IP) > 0 {
		return g.IP
	}
	var out []string
	for _, p := range strings.Split(ports, ",") {
		if g.Protocol != "" {
			p = g.Protocol + ":" + p
		}
		out = append(out, p)
	}
	return out
}
