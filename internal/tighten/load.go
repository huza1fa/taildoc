package tighten

import (
	"encoding/json"
	"fmt"
	"io"

	"tailscale.com/client/tailscale/v2"
)

// ReadFlows streams a saved response of Tailscale's network flow log API.
func ReadFlows(r io.Reader, handler tailscale.NetworkFlowLogHandler) error {
	dec := json.NewDecoder(r)
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return fmt.Errorf(`flow logs must be a JSON object with a "logs" array`)
	}
	found := false
	for dec.More() {
		name, err := dec.Token()
		if err != nil {
			return fmt.Errorf("parse flow logs: %w", err)
		}
		if name != "logs" {
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return fmt.Errorf("parse flow logs: %w", err)
			}
			continue
		}
		found = true
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("parse flow logs: %w", err)
		}
		if tok == nil {
			continue // null: no logs
		}
		if tok != json.Delim('[') {
			return fmt.Errorf(`flow logs: "logs" must be an array`)
		}
		for dec.More() {
			var log tailscale.NetworkFlowLog
			if err := dec.Decode(&log); err != nil {
				return fmt.Errorf("parse flow logs: %w", err)
			}
			if err := handler(log); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil {
			return fmt.Errorf("parse flow logs: %w", err)
		}
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("parse flow logs: %w", err)
	}
	if !found {
		return fmt.Errorf(`flow logs must be a JSON object with a "logs" array`)
	}
	return nil
}
