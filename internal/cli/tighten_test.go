package cli

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huza1fa/taildoc/internal/plan"
)

func TestTightenOfflineDemo(t *testing.T) {
	oldTransport := http.DefaultTransport
	http.DefaultTransport = rejectPlanNetwork{t}
	defer func() { http.DefaultTransport = oldTransport }()
	base := []string{"tighten", "--snapshot", "../../examples/demo-after.json", "--flows", "../../examples/demo-flows.json"}
	run := func(output string) string {
		return captureStdout(t, func() {
			if code := Run(append(append([]string{}, base...), "--output", output)); code != 0 {
				t.Fatalf("tighten --output %s exit %d", output, code)
			}
		})
	}
	text := run("text")
	t.Log(text)
	for _, want := range []string{
		"narrow: grant: group:engineering -> tag:db on tcp:22, tcp:5432",
		"=> grant: group:engineering -> tag:db on tcp:5432",
		"laptop -> db-prod tcp/22",
		"all still allowed",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	if _, _, err := plan.ParsePolicy([]byte(run("policy"))); err != nil {
		t.Errorf("policy output does not parse: %v", err)
	}
}

func TestTightenExitCodes(t *testing.T) {
	empty := filepath.Join(t.TempDir(), "flows.json")
	if err := os.WriteFile(empty, []byte(`{"logs":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := "../../examples/demo-after.json"
	for _, c := range []struct {
		args []string
		want int
	}{
		{[]string{"--snapshot", snap, "--flows", empty}, 1}, // no evidence is not "all unused"
		{[]string{"--days", "31"}, 2},
		{[]string{"--output", "yaml"}, 2},
		{[]string{"extra"}, 2},
	} {
		if got := Run(append([]string{"tighten"}, c.args...)); got != c.want {
			t.Errorf("tighten %v exit = %d, want %d", c.args, got, c.want)
		}
	}
}
