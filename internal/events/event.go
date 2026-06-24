package events

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

type EventType string

const (
	EventExec    EventType = "exec"
	EventOpen    EventType = "open"
	EventConnect EventType = "connect"
)

type Event struct {
	Timestamp     time.Time `json:"ts"`
	Type          EventType `json:"type"`
	PID           int       `json:"pid"`
	PPID          int       `json:"ppid,omitempty"`
	UID           int       `json:"uid"`
	Comm          string    `json:"comm,omitempty"`
	ParentComm    string    `json:"parent_comm,omitempty"`
	Path          string    `json:"path,omitempty"`
	Flags         string    `json:"flags,omitempty"`
	DstIP         string    `json:"dst_ip,omitempty"`
	DstPort       int       `json:"dst_port,omitempty"`
	Protocol      string    `json:"protocol,omitempty"`
	Container     string    `json:"container,omitempty"`
	ProcFSVisible *bool     `json:"procfs_visible,omitempty"`
}

type eventAlias struct {
	Timestamp     string    `json:"ts"`
	Type          EventType `json:"type"`
	PID           int       `json:"pid"`
	PPID          int       `json:"ppid,omitempty"`
	UID           int       `json:"uid"`
	Comm          string    `json:"comm,omitempty"`
	ParentComm    string    `json:"parent_comm,omitempty"`
	Path          string    `json:"path,omitempty"`
	Flags         string    `json:"flags,omitempty"`
	DstIP         string    `json:"dst_ip,omitempty"`
	DstPort       int       `json:"dst_port,omitempty"`
	Protocol      string    `json:"protocol,omitempty"`
	Container     string    `json:"container,omitempty"`
	ProcFSVisible *bool     `json:"procfs_visible,omitempty"`
}

func (e *Event) UnmarshalJSON(data []byte) error {
	var raw eventAlias
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	ts, err := parseTimestamp(raw.Timestamp)
	if err != nil {
		return err
	}
	e.Timestamp = ts
	e.Type = raw.Type
	e.PID = raw.PID
	e.PPID = raw.PPID
	e.UID = raw.UID
	e.Comm = raw.Comm
	e.ParentComm = raw.ParentComm
	e.Path = raw.Path
	e.Flags = raw.Flags
	e.DstIP = raw.DstIP
	e.DstPort = raw.DstPort
	e.Protocol = raw.Protocol
	e.Container = raw.Container
	e.ProcFSVisible = raw.ProcFSVisible
	return e.Validate()
}

func (e Event) MarshalJSON() ([]byte, error) {
	return json.Marshal(eventAlias{
		Timestamp:     e.Timestamp.UTC().Format(time.RFC3339Nano),
		Type:          e.Type,
		PID:           e.PID,
		PPID:          e.PPID,
		UID:           e.UID,
		Comm:          e.Comm,
		ParentComm:    e.ParentComm,
		Path:          e.Path,
		Flags:         e.Flags,
		DstIP:         e.DstIP,
		DstPort:       e.DstPort,
		Protocol:      e.Protocol,
		Container:     e.Container,
		ProcFSVisible: e.ProcFSVisible,
	})
}

func parseTimestamp(value string) (time.Time, error) {
	if strings.TrimSpace(value) == "" {
		return time.Time{}, fmt.Errorf("event timestamp is required")
	}
	if ts, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return ts, nil
	}
	if ts, err := time.Parse(time.RFC3339, value); err == nil {
		return ts, nil
	}
	return time.Time{}, fmt.Errorf("invalid timestamp %q, expected RFC3339", value)
}

func (e Event) Validate() error {
	switch e.Type {
	case EventExec, EventOpen, EventConnect:
	default:
		return fmt.Errorf("unsupported event type %q", e.Type)
	}
	if e.PID < 0 {
		return fmt.Errorf("pid must be non-negative")
	}
	if e.Type == EventConnect && e.DstPort < 0 {
		return fmt.Errorf("dst_port must be non-negative")
	}
	if e.Type != EventConnect && strings.TrimSpace(e.Path) == "" {
		return fmt.Errorf("%s event requires path", e.Type)
	}
	if e.Type == EventConnect && (strings.TrimSpace(e.DstIP) == "" || e.DstPort == 0) {
		return fmt.Errorf("connect event requires dst_ip and dst_port")
	}
	return nil
}

func (e Event) Actor() string {
	comm := e.Comm
	if comm == "" {
		comm = filepath.Base(e.Path)
	}
	if comm == "." || comm == string(filepath.Separator) {
		comm = "unknown"
	}
	return fmt.Sprintf("%s[%d]", comm, e.PID)
}

func (e Event) Summary() string {
	switch e.Type {
	case EventExec:
		return fmt.Sprintf("%s exec %s", e.Actor(), e.Path)
	case EventOpen:
		return fmt.Sprintf("%s open %s %s", e.Actor(), e.Path, e.Flags)
	case EventConnect:
		return fmt.Sprintf("%s connect %s:%d", e.Actor(), e.DstIP, e.DstPort)
	default:
		return fmt.Sprintf("%s %s", e.Actor(), e.Type)
	}
}
