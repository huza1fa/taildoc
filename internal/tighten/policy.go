package tighten

import (
	"encoding/json"

	"github.com/huza1fa/taildoc/internal/tailnet"
)

// PolicyRules is the acls and grants part of a policy file.
type PolicyRules struct {
	ACLs   []aclRule   `json:"acls,omitempty"`
	Grants []grantRule `json:"grants"`
}

type aclRule struct {
	Action     string    `json:"action"`
	Src        []string  `json:"src"`
	Proto      string    `json:"proto,omitempty"`
	Dst        []string  `json:"dst"`
	SrcPosture *[]string `json:"srcPosture,omitempty"`
}

type grantRule struct {
	Src        []string                    `json:"src"`
	Dst        []string                    `json:"dst"`
	IP         []string                    `json:"ip,omitempty"`
	App        map[string][]map[string]any `json:"app,omitempty"`
	SrcPosture *[]string                   `json:"srcPosture,omitempty"`
	Via        []string                    `json:"via,omitempty"`
}

// policyRules writes rules back in the syntax they came from. Legacy rules
// carried over stay in acls, so their meaning cannot shift in translation.
func policyRules(grants []*tailnet.Grant) PolicyRules {
	out := PolicyRules{Grants: []grantRule{}}
	for _, g := range grants {
		// An empty list opts out of the default posture, so it must survive.
		var posture *[]string
		if g.SrcPosture != nil {
			posture = &g.SrcPosture
		}
		if g.Legacy {
			out.ACLs = append(out.ACLs, aclRule{Action: "accept", Src: g.Sources, Proto: g.Protocol, Dst: g.Destinations, SrcPosture: posture})
			continue
		}
		out.Grants = append(out.Grants, grantRule{Src: g.Sources, Dst: g.Destinations, IP: g.IP, App: g.App, SrcPosture: posture, Via: g.Via})
	}
	return out
}

// HuJSON renders the rules for pasting into a policy file.
func (p PolicyRules) HuJSON() (string, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", err
	}
	return `// Proposed by taildoc tighten from observed traffic. Review before use.
// Replace the acls and grants sections of your policy file with these, keep
// every other section, then check the result with: taildoc plan
` + string(data) + "\n", nil
}
