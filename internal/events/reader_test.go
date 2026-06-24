package events

import (
	"strings"
	"testing"
)

func TestLoadNDJSON(t *testing.T) {
	raw := strings.NewReader(`
{"ts":"2026-06-24T09:15:00Z","type":"exec","pid":10,"uid":0,"comm":"bash","path":"/bin/bash","procfs_visible":true}
{"ts":"2026-06-24T09:15:01Z","type":"connect","pid":10,"uid":0,"comm":"bash","dst_ip":"203.0.113.10","dst_port":4444}
`)
	events, err := LoadNDJSON(raw)
	if err != nil {
		t.Fatalf("LoadNDJSON returned error: %v", err)
	}
	if got, want := len(events), 2; got != want {
		t.Fatalf("len(events) = %d, want %d", got, want)
	}
	if events[0].Type != EventExec || events[1].Type != EventConnect {
		t.Fatalf("unexpected event types: %#v", events)
	}
}

func TestLoadNDJSONRejectsInvalidEvent(t *testing.T) {
	raw := strings.NewReader(`{"ts":"2026-06-24T09:15:00Z","type":"connect","pid":10,"uid":0}`)
	_, err := LoadNDJSON(raw)
	if err == nil {
		t.Fatal("LoadNDJSON returned nil error for invalid connect event")
	}
}
