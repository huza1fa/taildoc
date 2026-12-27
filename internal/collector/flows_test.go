package collector

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/tailscale/v2"
)

func TestCollectFlowsReadsEveryWindow(t *testing.T) {
	var windows []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		windows = append(windows, q.Get("start")+" "+q.Get("end"))
		if len(windows) == 2 {
			fmt.Fprint(w, `{"logs":null}`) // a quiet window must not stop the rest
			return
		}
		fmt.Fprint(w, `{"logs":[{"nodeId":"n1"}]}`)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	since := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	n := 0
	err := collectFlowsFrom(context.Background(), &tailscale.Client{BaseURL: base, Tailnet: "test"}, since, since.Add(14*time.Hour),
		func(tailscale.NetworkFlowLog) error { n++; return nil })
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"2026-12-01T00:00:00Z 2026-12-01T06:00:00Z",
		"2026-12-01T06:00:00Z 2026-12-01T12:00:00Z",
		"2026-12-01T12:00:00Z 2026-12-01T14:00:00Z",
	}
	if n != 2 || strings.Join(windows, "\n") != strings.Join(want, "\n") {
		t.Fatalf("logs = %d, windows = %q", n, windows)
	}
}

func TestCollectFlowsExplainsRequirements(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"message":"forbidden"}`, http.StatusForbidden)
	}))
	defer server.Close()
	base, _ := url.Parse(server.URL)
	now := time.Now()
	err := collectFlowsFrom(context.Background(), &tailscale.Client{BaseURL: base, Tailnet: "test"}, now.Add(-time.Hour), now,
		func(tailscale.NetworkFlowLog) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "logs:network:read") || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
}
