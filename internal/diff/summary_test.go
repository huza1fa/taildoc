package diff

import (
	"testing"

	"github.com/huza1fa/taildoc/internal/tailnet"
)

func TestChangeTextIsReadable(t *testing.T) {
	oldT := &tailnet.Tailnet{Settings: &tailnet.Settings{DevicesApprovalOn: true, DevicesKeyDurationDays: 90}}
	newT := &tailnet.Tailnet{
		HasAccessRules: true,
		Grants: []*tailnet.Grant{
			{Sources: []string{"group:eng"}, Destinations: []string{"tag:db"}, IP: []string{"tcp:5432", "tcp:22"}},
			{Sources: []string{"group:eng"}, Destinations: []string{"tag:db:22"}, Protocol: "tcp", Legacy: true},
		},
		SSHRules:  []*tailnet.SSHRule{{Action: "accept", Sources: []string{"group:eng"}, Destinations: []string{"tag:db"}, Users: []string{"root"}}},
		NodeAttrs: []*tailnet.NodeAttr{{Targets: []string{"*"}, Attrs: []string{"funnel"}}},
		Settings:  &tailnet.Settings{DevicesKeyDurationDays: 180},
	}
	got := map[string]bool{}
	for _, c := range Diff(oldT, newT) {
		got[c.Kind+" "+c.Text()] = true
	}
	for _, want := range []string{
		"added grant: group:eng -> tag:db on tcp:22, tcp:5432",
		"added legacy acl: group:eng -> tag:db:22, protocol tcp",
		"added ssh rule accept: group:eng -> tag:db as root",
		"added node attribute funnel for *",
		"changed tailnet settings: device approval on -> off, device key lifetime 90 -> 180 days",
		"changed access policy mode: no rules (Tailscale's default policy) -> explicit rules",
	} {
		if !got[want] {
			t.Errorf("missing %q in %v", want, got)
		}
	}
}

// Two rules that compare as different must not read the same.
func TestGrantSummaryDistinguishesEveryComparedField(t *testing.T) {
	base := func() *tailnet.Grant {
		return &tailnet.Grant{Sources: []string{"a"}, Destinations: []string{"b"}}
	}
	seen := map[string]string{GrantSummary(base()): "base"}
	for name, edit := range map[string]func(*tailnet.Grant){
		"source":        func(g *tailnet.Grant) { g.Sources = nil },
		"destination":   func(g *tailnet.Grant) { g.Destinations = nil },
		"ip":            func(g *tailnet.Grant) { g.IP = []string{"*"} },
		"app":           func(g *tailnet.Grant) { g.App = map[string][]map[string]any{"example.com/cap": {{"role": "admin"}}} },
		"posture":       func(g *tailnet.Grant) { g.SrcPosture = []string{"posture:x"} },
		"empty posture": func(g *tailnet.Grant) { g.SrcPosture = []string{} },
		"via":           func(g *tailnet.Grant) { g.Via = []string{"tag:r"} },
		"protocol":      func(g *tailnet.Grant) { g.Protocol = "tcp" },
		"legacy":        func(g *tailnet.Grant) { g.Legacy = true },
	} {
		g := base()
		edit(g)
		s := GrantSummary(g)
		if other, dup := seen[s]; dup {
			t.Errorf("%s and %s both read %q", name, other, s)
		}
		seen[s] = name
	}
}
