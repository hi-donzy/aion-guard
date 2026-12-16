package client

import (
	"fmt"
	"time"
)

// HealthResponse mirrors GET /health from boled.
type HealthResponse struct {
	Status             string `json:"status"`
	AuthRequired       bool   `json:"authRequired"`
	AuthorityKeyID     string `json:"authorityKeyID,omitempty"`
	SignatureAlgorithm string `json:"signatureAlgorithm,omitempty"`
}

// ArchitectureResponse mirrors GET /v2/architecture from boled.
type ArchitectureResponse struct {
	OS             string   `json:"os"`
	Kernel         string   `json:"kernel"`
	Version        string   `json:"version"`
	Modules        []string `json:"modules"`
	Signals        []string `json:"signals"`
	Drivers        []string `json:"drivers"`
	MicroVMReady   bool     `json:"microVMReady"`
	ContainerReady bool     `json:"containerReady"`
	JudgeMode      string   `json:"judgeMode"`
	PairedRings    int      `json:"pairedRings"`
	JudgeID        string   `json:"judgeID"`
	BaseState      string   `json:"baseState"`
	LogEntries     int      `json:"logEntries"`
	GateURL        string   `json:"gate_url,omitempty"`
}

// RingIdentity is the public key identity enrolled with boled (never contains private key).
type RingIdentity struct {
	RingID       string `json:"ring_id"`
	DeviceLabel  string `json:"device_label"`
	PublicKeyHex string `json:"public_key_hex"`
}

// ApprovalRequest represents a live blocked outbound request awaiting operator decision.
type ApprovalRequest struct {
	ID         string    `json:"id"`
	SessionID  string    `json:"sessionID"`
	Method     string    `json:"method"`
	TargetHost string    `json:"targetHost"`
	TargetPath string    `json:"targetPath"`
	Reason     string    `json:"reason"`
	CreatedAt  time.Time `json:"createdAt"`
}

// EventQuery filters GET /v2/gate/events requests.
type EventQuery struct {
	Limit    int
	SinceSeq uint64
	BoxID    string
}

// GateEvent represents one bounded Gate proxy audit event returned by GET /v2/gate/events.
type GateEvent struct {
	Seq        uint64 `json:"seq"`
	Timestamp  string `json:"timestamp"`
	BoxID      string `json:"box_id"`
	Method     string `json:"method"`
	Host       string `json:"host"`
	TaintLevel int    `json:"taint_level"`
	Decision   string `json:"decision"`
	Reason     string `json:"reason"`
}

// GateEventsResponse mirrors GET /v2/gate/events from boled.
type GateEventsResponse struct {
	Events       []GateEvent `json:"events"`
	NextSeq      uint64      `json:"next_seq"`
	Dropped      uint64      `json:"dropped"`
	ProxyEnabled bool        `json:"proxy_enabled"`
}

// APIError represents a non-2xx HTTP response from boled.
type APIError struct {
	StatusCode int
	Message    string
	Output     string
	RawBody    string
}

// Error formats the HTTP error without exposing credentials.
func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("boled HTTP %d: %s", e.StatusCode, e.Message)
	}
	if e.RawBody != "" {
		body := e.RawBody
		const maxRawErrBytes = 512
		if len(body) > maxRawErrBytes {
			body = body[:maxRawErrBytes] + "..."
		}
		return fmt.Sprintf("boled HTTP %d: %s", e.StatusCode, body)
	}
	return fmt.Sprintf("boled HTTP %d", e.StatusCode)
}
