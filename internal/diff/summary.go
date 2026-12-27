package diff

import (
	"fmt"
	"sort"
	"strings"

	"github.com/huza1fa/taildoc/internal/tailnet"
)

// GrantSummary renders a rule for people. It must mention every field that
// grantCanonical compares, or two different rules could read the same.
func GrantSummary(g *tailnet.Grant) string {
	kind := "grant"
	if g.Legacy {
		kind = "legacy acl"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s: %s -> %s", kind, list(g.Sources), list(g.Destinations))
	if len(g.IP) > 0 {
		b.WriteString(" on " + list(g.IP))
	}
	if g.Protocol != "" {
		b.WriteString(", protocol " + g.Protocol)
	}
	if len(g.App) > 0 {
		b.WriteString(", app " + canonicalJSON(g.App))
	}
	if len(g.SrcPosture) > 0 {
		b.WriteString(", requires " + list(g.SrcPosture))
	} else if g.SrcPosture != nil {
		b.WriteString(", ignores the default posture")
	}
	if len(g.Via) > 0 {
		b.WriteString(", via " + list(g.Via))
	}
	return b.String()
}

func settingsSummary(old, new tailnet.Settings) string {
	onOff := func(on bool) string {
		if on {
			return "on"
		}
		return "off"
	}
	var parts []string
	toggle := func(name string, before, after bool) {
		if before != after {
			parts = append(parts, fmt.Sprintf("%s %s -> %s", name, onOff(before), onOff(after)))
		}
	}
	toggle("device approval", old.DevicesApprovalOn, new.DevicesApprovalOn)
	toggle("user approval", old.UsersApprovalOn, new.UsersApprovalOn)
	toggle("auto-updates", old.DevicesAutoUpdatesOn, new.DevicesAutoUpdatesOn)
	if old.DevicesKeyDurationDays != new.DevicesKeyDurationDays {
		parts = append(parts, fmt.Sprintf("device key lifetime %d -> %d days", old.DevicesKeyDurationDays, new.DevicesKeyDurationDays))
	}
	return "tailnet settings: " + strings.Join(parts, ", ")
}

func policyMode(t *tailnet.Tailnet) string {
	if t.HasAccessRules {
		return "explicit rules"
	}
	return "no rules (Tailscale's default policy)"
}

func list(values []string) string {
	if len(values) == 0 {
		return "(none)"
	}
	c := append([]string(nil), values...)
	sort.Strings(c)
	return strings.Join(c, ", ")
}
