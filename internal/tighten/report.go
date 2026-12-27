package tighten

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/huza1fa/taildoc/internal/diff"
	"github.com/huza1fa/taildoc/internal/policy"
	"github.com/huza1fa/taildoc/internal/tailnet"
)

// Rule outcomes.
const (
	Narrow    = "narrow"    // used, but allows more than was seen
	Unused    = "unused"    // no traffic matched
	Redundant = "redundant" // traffic matched, all of it covered by more specific rules
	Unchanged = "unchanged" // everything it lists was used
	Kept      = "kept"      // cannot be judged, so carried over
)

// ErrNoFlows means there is no evidence, which is not evidence of no use.
var ErrNoFlows = errors.New("no usable flow logs in this period, so nothing can be concluded about unused access")

type RuleReport struct {
	Rule        string   `json:"rule"`
	Status      string   `json:"status"`
	Reason      string   `json:"reason,omitempty"`
	Replacement []string `json:"replacement,omitempty"`
}

type Report struct {
	From             time.Time           `json:"from"`
	To               time.Time           `json:"to"`
	Records          int                 `json:"records"`
	ReportingDevices int                 `json:"reporting_devices"`
	Devices          int                 `json:"devices"`
	Connections      int                 `json:"connections"` // distinct, all still allowed by the proposal
	Rules            []RuleReport        `json:"rules"`
	Notes            []string            `json:"notes"`
	AccessRemoved    []diff.AccessChange `json:"access_removed"`
	Proposal         []*tailnet.Grant    `json:"-"`
	Policy           PolicyRules         `json:"policy"`
}

// Report turns the flows seen so far into a verdict per rule and a proposal.
// The proposal is replayed against every connection before it is returned.
func (a *Analyzer) Report(ctx context.Context) (Report, error) {
	r := Report{From: a.first, To: a.last, Records: a.records, ReportingDevices: len(a.reporting), Rules: []RuleReport{}, AccessRemoved: []diff.AccessChange{}}
	for _, d := range a.source.Devices {
		if d != nil {
			r.Devices++
		}
	}
	if len(a.used) == 0 && a.underKept == 0 && !a.exitSeen {
		return r, ErrNoFlows
	}
	byRule := map[int][]*atom{}
	for at := range a.used {
		byRule[at.rule] = append(byRule[at.rule], at)
	}
	for i, g := range a.rules {
		rule := RuleReport{Rule: diff.GrantSummary(g)}
		var replacement []*tailnet.Grant
		reason, kept := a.kept[i]
		usesInternet := a.exitSeen && !kept && hasWildcardDestination(g)
		switch {
		case kept:
			rule.Status, rule.Reason = Kept, reason
			replacement = []*tailnet.Grant{g}
		case len(byRule[i]) == 0 && !usesInternet:
			rule.Status = Unused
			if a.touched[i] {
				rule.Status, rule.Reason = Redundant, "more specific rules allow all the traffic it matched"
			}
			replacement = appRemainder(g)
		case a.fullyUsed(g, byRule[i]):
			rule.Status = Unchanged
			replacement = []*tailnet.Grant{g}
		default:
			rule.Status = Narrow
			replacement = a.narrowRule(g, byRule[i])
			if usesInternet {
				// Exit node logs omit who went where, so keep all of it.
				replacement = append(replacement, internetGrants(g)...)
				rule.Reason = "exit node traffic was seen but not who used it, so internet access is kept for all its sources"
			}
			replacement = append(replacement, appRemainder(g)...)
		}
		if rule.Status != Kept && rule.Status != Unchanged {
			for _, n := range replacement {
				rule.Replacement = append(rule.Replacement, diff.GrantSummary(n))
			}
		}
		r.Proposal = append(r.Proposal, replacement...)
		r.Rules = append(r.Rules, rule)
	}

	candidate := *a.source
	candidate.Grants, candidate.HasAccessRules = r.Proposal, true
	n, err := a.replay(&candidate)
	if err != nil {
		return r, err
	}
	r.Connections = n
	r.Policy = policyRules(r.Proposal)
	r.Notes = a.notes()

	impact, err := diff.AccessImpact(ctx, a.source, &candidate, diff.ImpactOptions{})
	switch {
	case ctx.Err() != nil:
		return r, ctx.Err()
	case err != nil:
		r.Notes = append(r.Notes, "Removed access was not listed: "+err.Error())
	}
	for _, c := range impact.Changes {
		if c.Kind == "gained" {
			return r, fmt.Errorf("internal error: the proposal would add access from %s to %s; please report this", c.Source, c.Destination)
		}
		if c.Kind == "lost" {
			r.AccessRemoved = append(r.AccessRemoved, c)
		}
	}
	return r, nil
}

// replay checks that the proposal still permits every connection seen.
func (a *Analyzer) replay(candidate *tailnet.Tailnet) (int, error) {
	t := *candidate
	t.Devices = a.narrow.Devices
	n := 0
	for _, pairs := range a.used {
		for p, u := range pairs {
			for port := range u.ports {
				n++
				if !policy.Evaluate(&t, a.request(p, port)).Allowed {
					return n, fmt.Errorf("internal error: the proposal would block %s to %s (%s), which was seen in use; please report this", a.name(p.src), a.name(p.dst), entry(p.proto, port))
				}
			}
		}
	}
	return n, nil
}

// fullyUsed reports whether a rule lists only things that were seen in use, in
// which case rewriting it would be churn.
func (a *Analyzer) fullyUsed(g *tailnet.Grant, atoms []*atom) bool {
	sources, destinations := map[string]bool{}, map[string]bool{}
	seen := map[string]bool{} // destination + proto:port, and destination + port
	for _, at := range atoms {
		if at.src == "*" || at.dst == "*" {
			return false
		}
		full := at.grant.Destinations[0]
		sources[at.src], destinations[full] = true, true
		for p, u := range a.used[at] {
			for port := range u.ports {
				seen[full+" "+entry(p.proto, port)] = true
				seen[full+" "+strconv.Itoa(port)] = true
			}
		}
	}
	for _, s := range g.Sources {
		if !sources[s] {
			return false
		}
	}
	for _, d := range g.Destinations {
		_, ports, _ := policy.SplitDestination(d)
		if !destinations[d] {
			return false
		}
		// Ranges and wildcards never appear in seen, so they are not fully used.
		for _, e := range networkEntries(g, ports) {
			for _, single := range splitEntry(e) {
				if !seen[d+" "+single] {
					return false
				}
			}
		}
	}
	return true
}

// splitEntry turns "tcp:22,80" into "tcp:22" and "tcp:80".
func splitEntry(e string) []string {
	proto, ports, qualified := strings.Cut(e, ":")
	if !qualified {
		return strings.Split(e, ",")
	}
	var out []string
	for _, p := range strings.Split(ports, ",") {
		out = append(out, proto+":"+p)
	}
	return out
}

// narrowRule rebuilds a rule from the traffic credited to it. Listed selectors
// stay as they are; a wildcard becomes the identities actually seen behind it.
func (a *Analyzer) narrowRule(g *tailnet.Grant, atoms []*atom) []*tailnet.Grant {
	type pair struct{ src, dst string }
	entries := map[pair]map[string]bool{}
	for _, at := range atoms {
		for p, u := range a.used[at] {
			key := pair{at.src, at.dst}
			if key.src == "*" {
				key.src = a.identity(p.src)
			}
			if key.dst == "*" {
				key.dst = a.identity(p.dst)
			}
			if entries[key] == nil {
				entries[key] = map[string]bool{}
			}
			if u.wide {
				for _, e := range networkEntries(at.grant, at.ports) {
					entries[key][e] = true
				}
				continue
			}
			for port := range u.ports {
				entries[key][entry(p.proto, port)] = true
			}
		}
	}
	// Combine sources sharing a destination and ports, then destinations
	// sharing sources and ports. Neither step adds a pair that was not seen.
	type group struct{ left, ip string }
	bySource := map[group][]string{}
	for key, set := range entries {
		k := group{key.dst, joinEntries(set)}
		bySource[k] = append(bySource[k], key.src)
	}
	byDestination := map[group][]string{}
	for k, sources := range bySource {
		sort.Strings(sources)
		j := group{strings.Join(sources, "\x00"), k.ip}
		byDestination[j] = append(byDestination[j], k.left)
	}
	var out []*tailnet.Grant
	for k, destinations := range byDestination {
		sort.Strings(destinations)
		out = append(out, &tailnet.Grant{
			Sources: strings.Split(k.left, "\x00"), Destinations: destinations,
			IP: strings.Split(k.ip, "\x00"), SrcPosture: g.SrcPosture,
		})
	}
	sort.Slice(out, func(i, j int) bool { return diff.GrantSummary(out[i]) < diff.GrantSummary(out[j]) })
	return out
}

// identity is the selector that stands in for a wildcard: a device's tag or
// owner, or the subnet route that covers an address behind a router.
func (a *Analyzer) identity(key string) string {
	d := a.byKey[key]
	if len(d.Tags) > 0 {
		tags := append([]string(nil), d.Tags...)
		sort.Strings(tags)
		return tags[0]
	}
	if d.Owner != "" {
		return d.Owner
	}
	ip, err := netip.ParseAddr(key)
	if err != nil {
		return key
	}
	best := netip.Prefix{}
	for _, router := range a.source.Devices {
		if router == nil {
			continue
		}
		for _, route := range router.EnabledRoutes {
			p, err := netip.ParsePrefix(route)
			if err == nil && p.Bits() > 0 && p.Contains(ip) && (!best.IsValid() || p.Bits() > best.Bits()) {
				best = p
			}
		}
	}
	if best.IsValid() {
		return best.String()
	}
	return key
}

func hasWildcardDestination(g *tailnet.Grant) bool {
	for _, dst := range g.Destinations {
		if host, _, _ := policy.SplitDestination(dst); host == "*" {
			return true
		}
	}
	return false
}

func internetGrants(g *tailnet.Grant) []*tailnet.Grant {
	var out []*tailnet.Grant
	for _, dst := range g.Destinations {
		if host, ports, _ := policy.SplitDestination(dst); host == "*" {
			out = append(out, &tailnet.Grant{
				Sources: g.Sources, Destinations: []string{"autogroup:internet"},
				IP: networkEntries(g, ports), SrcPosture: g.SrcPosture,
			})
		}
	}
	return out
}

// appRemainder keeps application capabilities, which flow logs say nothing about.
func appRemainder(g *tailnet.Grant) []*tailnet.Grant {
	if len(g.App) == 0 {
		return nil
	}
	return []*tailnet.Grant{{Sources: g.Sources, Destinations: g.Destinations, App: g.App, SrcPosture: g.SrcPosture}}
}

func (a *Analyzer) notes() []string {
	notes := []string{"Access that is rare but important, such as emergency logins or yearly jobs, may not appear in this period. Review every removal."}
	if span := a.last.Sub(a.first); span < 14*24*time.Hour {
		notes = append(notes, fmt.Sprintf("The logs cover only %.1f days. Two weeks or more gives a more reliable picture.", span.Hours()/24))
	}
	silent := 0
	for id := range a.nodeIDs {
		if !a.reporting[id] {
			silent++
		}
	}
	if silent > 0 {
		notes = append(notes, fmt.Sprintf("%d device(s) sent no flow logs. Traffic between two such devices is invisible here.", silent))
	}
	sample := func(set map[string]bool, format string) {
		if len(set) == 0 {
			return
		}
		all := make([]string, 0, len(set))
		for s := range set {
			all = append(all, s)
		}
		sort.Strings(all)
		list := strings.Join(all[:min(len(all), maxSamples)], "; ")
		if len(all) > maxSamples {
			list += fmt.Sprintf("; and %d more", len(all)-maxSamples)
		}
		notes = append(notes, fmt.Sprintf(format, len(all), list))
	}
	sample(a.unmatched, "Traffic between %d pair(s) is not allowed by the current policy, which may have changed since. The proposal does not add access for it: %s")
	sample(a.strangers, "%d Tailscale address(es) are not in the inventory, such as removed devices or Tailscale Services. Access to them is kept where it was used: %s")
	sample(a.ambiguous, "The side that opened the connection is unclear for %d pair(s), so access is kept in both directions: %s")
	if a.unreadable > 0 {
		notes = append(notes, fmt.Sprintf("%d traffic entries had no usable address or protocol and were ignored.", a.unreadable))
	}
	return notes
}

func entry(proto string, port int) string {
	if port < 0 {
		return proto + ":*"
	}
	return proto + ":" + strconv.Itoa(port)
}

// joinEntries orders entries by protocol and then numerically by port.
func joinEntries(set map[string]bool) string {
	if set["*"] {
		return "*" // covers everything else
	}
	out := make([]string, 0, len(set))
	for e := range set {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool {
		pi, si, _ := strings.Cut(out[i], ":")
		pj, sj, _ := strings.Cut(out[j], ":")
		ni, _ := strconv.Atoi(si)
		nj, _ := strconv.Atoi(sj)
		if pi != pj || ni == nj {
			return out[i] < out[j]
		}
		return ni < nj
	})
	return strings.Join(out, "\x00")
}
