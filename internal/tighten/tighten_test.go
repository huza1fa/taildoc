package tighten

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/tailscale/v2"

	"github.com/huza1fa/taildoc/internal/diff"
	"github.com/huza1fa/taildoc/internal/plan"
	"github.com/huza1fa/taildoc/internal/policy"
	"github.com/huza1fa/taildoc/internal/tailnet"
)

const (
	alice = "100.64.0.1"
	bob   = "100.64.0.2"
	db    = "100.64.0.3"
	web   = "100.64.0.4"
)

func network(grants ...*tailnet.Grant) *tailnet.Tailnet {
	return &tailnet.Tailnet{
		HasAccessRules: true,
		Users:          []*tailnet.User{{LoginName: "alice@example.com", Role: "member"}, {LoginName: "bob@example.com", Role: "member"}},
		Groups:         map[string][]string{"group:eng": {"alice@example.com", "bob@example.com"}},
		Devices: []*tailnet.Device{
			{ID: "1", NodeID: "n1", Hostname: "alice-pc", Owner: "alice@example.com", Addresses: []string{alice, "fd7a:115c:a1e0::1"}},
			{ID: "2", NodeID: "n2", Hostname: "bob-pc", Owner: "bob@example.com", Addresses: []string{bob}},
			{ID: "3", NodeID: "n3", Hostname: "db", Tags: []string{"tag:db"}, Addresses: []string{db}, EnabledRoutes: []string{"10.0.0.0/8", "10.1.0.0/16"}},
			{ID: "4", NodeID: "n4", Hostname: "web", Tags: []string{"tag:web"}, Addresses: []string{web}},
		},
		Grants: grants,
	}
}

func grant(src, dst string, ip ...string) *tailnet.Grant {
	return &tailnet.Grant{Sources: strings.Split(src, ","), Destinations: strings.Split(dst, ","), IP: ip}
}

func tcp(src, dst string) tailscale.TrafficStats {
	return tailscale.TrafficStats{Proto: 6, Src: src, Dst: dst}
}

func virtual(stats ...tailscale.TrafficStats) tailscale.NetworkFlowLog {
	return tailscale.NetworkFlowLog{NodeID: "n1", Logged: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), VirtualTraffic: stats}
}

func analyze(t *testing.T, tn *tailnet.Tailnet, logs ...tailscale.NetworkFlowLog) Report {
	t.Helper()
	a := NewAnalyzer(tn)
	for _, l := range logs {
		if err := a.Add(l); err != nil {
			t.Fatal(err)
		}
	}
	r, err := a.Report(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func proposal(r Report) []string {
	out := []string{}
	for _, g := range r.Proposal {
		out = append(out, diff.GrantSummary(g))
	}
	return out
}

func statuses(r Report) []string {
	var out []string
	for _, rule := range r.Rules {
		out = append(out, rule.Status)
	}
	return out
}

func expect(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s:\n got %q\nwant %q", what, got, want)
	}
}

func TestNarrowsPortsAndDropsUnusedRules(t *testing.T) {
	r := analyze(t, network(grant("group:eng", "tag:db", "*"), grant("group:eng", "tag:web", "tcp:443")),
		virtual(tcp(alice+":50000", db+":5432")))
	expect(t, "statuses", statuses(r), []string{Narrow, Unused})
	expect(t, "proposal", proposal(r), []string{"grant: group:eng -> tag:db on tcp:5432"})
	if len(r.AccessRemoved) == 0 || r.Connections != 1 {
		t.Errorf("removed %d, connections %d", len(r.AccessRemoved), r.Connections)
	}
}

// The logging node is always src, so the server's own log is reversed.
func TestServerSideLogIsTheSameConnection(t *testing.T) {
	tn := network(grant("*", "*", "*"))
	want := []string{"grant: alice@example.com -> tag:db on tcp:5432"}
	expect(t, "client log", proposal(analyze(t, tn, virtual(tcp(alice+":50000", db+":5432")))), want)
	expect(t, "server log", proposal(analyze(t, tn, virtual(tcp(db+":5432", alice+":50000")))), want)
}

func TestPolicyDecidesDirectionBeforePortNumbers(t *testing.T) {
	// The service listens on a high port, but only one direction is permitted.
	r := analyze(t, network(grant("group:eng", "tag:db", "tcp:1-65535")), virtual(tcp(alice+":40000", db+":50051")))
	expect(t, "proposal", proposal(r), []string{"grant: group:eng -> tag:db on tcp:50051"})
}

func TestUnclearDirectionKeepsBoth(t *testing.T) {
	r := analyze(t, network(grant("*", "*", "*")), virtual(tcp(alice+":22000", web+":22000")))
	expect(t, "proposal", proposal(r), []string{
		"grant: alice@example.com -> tag:web on tcp:22000",
		"grant: tag:web -> alice@example.com on tcp:22000",
	})
	if !strings.Contains(strings.Join(r.Notes, "\n"), "unclear") {
		t.Errorf("no note about direction: %q", r.Notes)
	}
}

func TestMissingRulesAreTreatedAsAllowAll(t *testing.T) {
	tn := network()
	tn.HasAccessRules = false
	r := analyze(t, tn, virtual(tcp(alice+":50000", db+":22"), tcp(bob+":50000", db+":22")))
	expect(t, "proposal", proposal(r), []string{"grant: alice@example.com, bob@example.com -> tag:db on tcp:22"})
	if tn.HasAccessRules || len(tn.Grants) != 0 || len(tn.Devices) != 4 {
		t.Error("the snapshot was modified")
	}
}

func TestBroadRuleCoveredBySpecificRuleIsRedundant(t *testing.T) {
	r := analyze(t, network(grant("*", "*", "*"), grant("group:eng", "tag:db", "tcp:5432")), virtual(tcp(alice+":50000", db+":5432")))
	expect(t, "statuses", statuses(r), []string{Redundant, Unchanged})
	expect(t, "proposal", proposal(r), []string{"grant: group:eng -> tag:db on tcp:5432"})
}

func TestUnusedSelectorsAreDropped(t *testing.T) {
	r := analyze(t, network(grant("group:eng,tag:web", "tag:db,tag:web", "tcp:5432")), virtual(tcp(alice+":50000", db+":5432")))
	expect(t, "proposal", proposal(r), []string{"grant: group:eng -> tag:db on tcp:5432"})
}

// Everything taildoc cannot judge must survive even with no matching traffic.
func TestRulesThatCannotBeJudgedAreKept(t *testing.T) {
	with := func(edit func(*tailnet.Grant)) *tailnet.Grant {
		g := grant("group:eng", "tag:web", "tcp:443")
		edit(g)
		return g
	}
	for name, g := range map[string]*tailnet.Grant{
		"posture":             with(func(g *tailnet.Grant) { g.SrcPosture = []string{"posture:x"} }),
		"via":                 with(func(g *tailnet.Grant) { g.Via = []string{"tag:db"} }),
		"app only":            with(func(g *tailnet.Grant) { g.IP, g.App = nil, map[string][]map[string]any{"example.com/cap": nil} }),
		"undefined group":     with(func(g *tailnet.Grant) { g.Sources = []string{"group:missing"} }),
		"unsupported source":  with(func(g *tailnet.Grant) { g.Sources = []string{"autogroup:shared"} }),
		"service destination": with(func(g *tailnet.Grant) { g.Destinations = []string{"svc:api"} }),
		"mixed destination":   with(func(g *tailnet.Grant) { g.Destinations = []string{"tag:web", "svc:api"} }),
		"internet":            with(func(g *tailnet.Grant) { g.Destinations = []string{"autogroup:internet"} }),
		"bad ports":           with(func(g *tailnet.Grant) { g.IP = []string{"tcp:https"} }),
	} {
		t.Run(name, func(t *testing.T) {
			r := analyze(t, network(g, grant("group:eng", "tag:db", "tcp:22")), virtual(tcp(alice+":50000", db+":22")))
			expect(t, "statuses", statuses(r), []string{Kept, Unchanged})
			if r.Proposal[0] != g {
				t.Error("kept rule was rewritten")
			}
		})
	}
}

func TestRoleSelectorForUnlistedUserIsKept(t *testing.T) {
	tn := network(grant("autogroup:member", "tag:db", "*"))
	tn.Users = nil
	r := analyze(t, tn, virtual(tcp(alice+":50000", db+":22")))
	expect(t, "statuses", statuses(r), []string{Kept})
}

func TestAppCapabilitiesSurviveNarrowing(t *testing.T) {
	g := grant("group:eng", "tag:db", "*")
	g.App = map[string][]map[string]any{"example.com/cap": {{"role": "admin"}}}
	r := analyze(t, network(g), virtual(tcp(alice+":50000", db+":22")))
	expect(t, "proposal", proposal(r), []string{
		"grant: group:eng -> tag:db on tcp:22",
		`grant: group:eng -> tag:db, app {"example.com/cap":[{"role":"admin"}]}`,
	})
}

func TestExitNodeUseIsKeptForWildcardRules(t *testing.T) {
	log := virtual(tcp(alice+":50000", db+":22"))
	log.ExitTraffic = []tailscale.TrafficStats{{Src: bob + ":0"}}
	r := analyze(t, network(grant("*", "*", "*")), log)
	expect(t, "proposal", proposal(r), []string{
		"grant: alice@example.com -> tag:db on tcp:22",
		"grant: * -> autogroup:internet on *",
	})
}

func TestSubnetTrafficUsesTheNarrowestRoute(t *testing.T) {
	log := virtual()
	// Written by the router, which puts the outside address first.
	log.SubnetTraffic = []tailscale.TrafficStats{tcp("10.1.2.3:443", alice+":50000")}
	r := analyze(t, network(grant("*", "*", "*")), log)
	expect(t, "proposal", proposal(r), []string{"grant: alice@example.com -> 10.1.0.0/16 on tcp:443"})
}

func TestAddressMissingFromInventoryIsKeptAndNoted(t *testing.T) {
	r := analyze(t, network(grant("*", "*", "*")), virtual(tcp(alice+":50000", "100.99.9.9:443")))
	expect(t, "proposal", proposal(r), []string{"grant: alice@example.com -> 100.99.9.9 on tcp:443"})
	if !strings.Contains(strings.Join(r.Notes, "\n"), "100.99.9.9") {
		t.Errorf("no note: %q", r.Notes)
	}
}

func TestTrafficThePolicyForbidsIsNotAdded(t *testing.T) {
	r := analyze(t, network(grant("group:eng", "tag:db", "tcp:22")),
		virtual(tcp(alice+":50000", db+":22"), tcp(alice+":50001", web+":443")))
	expect(t, "proposal", proposal(r), []string{"grant: group:eng -> tag:db on tcp:22"})
	if !strings.Contains(strings.Join(r.Notes, "\n"), "not allowed by the current policy") {
		t.Errorf("no note: %q", r.Notes)
	}
}

func TestManyPortsKeepTheRulesOwnRange(t *testing.T) {
	var stats []tailscale.TrafficStats
	for port := 10000; port < 10000+maxPorts+5; port++ {
		stats = append(stats, tcp(alice+":50000", fmt.Sprintf("%s:%d", db, port)))
	}
	r := analyze(t, network(grant("group:eng", "tag:db,tag:web", "tcp:10000-20000")), virtual(stats...))
	proposed := proposal(r)
	if len(proposed) != 1 || !strings.Contains(proposed[0], "tcp:10000-20000") || strings.Contains(proposed[0], "tag:web") {
		t.Errorf("proposal = %q", proposed)
	}
}

func TestLegacyRules(t *testing.T) {
	legacy := func(proto string, dst ...string) *tailnet.Grant {
		return &tailnet.Grant{Sources: []string{"group:eng"}, Destinations: dst, Protocol: proto, Legacy: true}
	}
	ping := tailscale.TrafficStats{Proto: 1, Src: alice + ":0", Dst: db + ":0"}
	r := analyze(t, network(legacy("", "tag:db:*"), legacy("tcp", "tag:web:443")),
		virtual(tcp(alice+":50000", db+":5432"), ping, tcp(alice+":50000", web+":443")))
	expect(t, "statuses", statuses(r), []string{Narrow, Unchanged})
	expect(t, "proposal", proposal(r), []string{
		"grant: group:eng -> tag:db on icmp:*, tcp:5432",
		"legacy acl: group:eng -> tag:web:443, protocol tcp",
	})
}

func TestNoEvidenceIsAnError(t *testing.T) {
	a := NewAnalyzer(network(grant("*", "*", "*")))
	if _, err := a.Report(context.Background()); !errors.Is(err, ErrNoFlows) {
		t.Fatalf("err = %v, want ErrNoFlows", err)
	}
}

// What a user pastes must mean exactly what was verified.
func TestPolicyOutputRoundTrips(t *testing.T) {
	kept := &tailnet.Grant{Sources: []string{"group:eng"}, Destinations: []string{"tag:web:443"}, Protocol: "tcp", Legacy: true, SrcPosture: []string{"posture:x"}}
	optOut := grant("group:eng", "tag:db", "*")
	optOut.SrcPosture = []string{}
	tn := network(kept, optOut)
	tn.DefaultSrcPosture = []string{"posture:x"}
	r := analyze(t, tn, virtual(tcp(alice+":50000", db+":22")))
	text, err := r.Policy.HuJSON()
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, err := plan.ParsePolicy([]byte(text))
	if err != nil {
		t.Fatalf("%v in\n%s", err, text)
	}
	back := &tailnet.Tailnet{}
	policy.Normalize(back, parsed)
	var got []string
	for _, g := range back.Grants {
		got = append(got, diff.GrantSummary(g))
	}
	want := proposal(r)
	slices.Sort(got)
	slices.Sort(want)
	expect(t, "round trip", got, want)
}

func TestReadFlows(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int
		ok   bool
	}{
		{`{"logs":[{"nodeId":"a"},{"nodeId":"b"}]}`, 2, true},
		{`{"other":{"x":1},"logs":[{"nodeId":"a"}]}`, 1, true},
		{`{"logs":null}`, 0, true},
		{`{}`, 0, false},
		{`[]`, 0, false},
		{`{"logs":[{"nodeId":"a"}`, 1, false},
	} {
		n := 0
		err := ReadFlows(strings.NewReader(tc.in), func(tailscale.NetworkFlowLog) error { n++; return nil })
		if n != tc.want || (err == nil) != tc.ok {
			t.Errorf("%s: n=%d err=%v", tc.in, n, err)
		}
	}
}
