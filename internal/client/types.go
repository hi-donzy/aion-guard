package client

import (
	"encoding/json"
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

// ConnectorSummary represents one redacted Gate connector reported by GET /v2/gate/connectors.
type ConnectorSummary struct {
	Name             string   `json:"name"`
	Source           string   `json:"source"`
	AllowedTargets   []string `json:"allowed_targets,omitempty"`
	AllowedBranches  []string `json:"allowed_branches,omitempty"`
	AllowedMethods   []string `json:"allowed_methods,omitempty"`
	ReadOnlyPrefixes []string `json:"read_only_prefixes,omitempty"`
	APIBaseURL       string   `json:"api_base_url,omitempty"`
	HasCredentials   bool     `json:"has_credentials"`
	SMTPHost         string   `json:"smtp_host,omitempty"`
	SMTPPort         int      `json:"smtp_port,omitempty"`
	From             string   `json:"from,omitempty"`
	DefaultUser      string   `json:"default_user,omitempty"`
	AuthorName       string   `json:"author_name,omitempty"`
	PublicRepo       bool     `json:"public_repo,omitempty"`
	DefaultTaint     int      `json:"default_taint,omitempty"`
}

// ConnectorsResponse mirrors GET /v2/gate/connectors from boled.
type ConnectorsResponse struct {
	RepoDir    string             `json:"repo_dir"`
	Connectors []ConnectorSummary `json:"connectors"`
}

// OutboxQuery filters GET /v2/gate/outbox requests.
type OutboxQuery struct {
	RepoDir string
	BoxID   string
	Status  string
}

// OutboxItem represents one staged or dispatched outbox action.
type OutboxItem struct {
	ID             string         `json:"id"`
	Seq            uint64         `json:"seq"`
	BoxID          string         `json:"box_id"`
	Connector      string         `json:"connector"`
	Operation      string         `json:"operation"`
	Target         string         `json:"target"`
	SlotKey        string         `json:"slot_key,omitempty"`
	IdempotencyKey string         `json:"idempotency_key"`
	PayloadSHA256  string         `json:"payload_sha256"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	Status         string         `json:"status"`
	Receipt        string         `json:"receipt,omitempty"`
	CreatedAt      string         `json:"created_at"`
	TxID           string         `json:"tx_id,omitempty"`
	Preview        string         `json:"preview,omitempty"`
}

// OutboxCounts summarizes outbox items by lifecycle status.
type OutboxCounts struct {
	Draft     int `json:"draft"`
	Pending   int `json:"pending"`
	Attempted int `json:"attempted"`
	Unknown   int `json:"unknown"`
	Acked     int `json:"acked"`
	Cancelled int `json:"cancelled"`
}

// ProxyStagedItem represents a staged container or microvm proxy write in the outbox.
type ProxyStagedItem struct {
	ID            string    `json:"id"`
	BoxID         string    `json:"box_id"`
	SessionKey    string    `json:"session_key,omitempty"`
	Driver        string    `json:"driver,omitempty"`
	Method        string    `json:"method"`
	TargetHost    string    `json:"target_host"`
	TargetPath    string    `json:"target_path"`
	PayloadSHA256 string    `json:"payload_sha256"`
	CreatedAt     time.Time `json:"created_at"`
}

// OutboxResponse mirrors GET /v2/gate/outbox from boled.
type OutboxResponse struct {
	RepoDir     string            `json:"repo_dir"`
	Items       []OutboxItem      `json:"items"`
	ProxyStaged []ProxyStagedItem `json:"proxy_staged,omitempty"`
	Counts      OutboxCounts      `json:"counts"`
}

// ApprovalDecisionResponse mirrors POST /approvals/{id}/approve or /deny from boled.
type ApprovalDecisionResponse struct {
	ID      string `json:"id"`
	Allowed bool   `json:"allowed"`
}

// EnrollRingResponse mirrors POST /v2/rings from boled.
type EnrollRingResponse struct {
	Enrolled RingIdentity `json:"enrolled"`
}

// JudgeBrief holds the canonical operator-facing summary verified by boled's judge.
type JudgeBrief struct {
	PolicyVersion string   `json:"policy_version"`
	Revision      string   `json:"revision,omitempty"`
	Base          string   `json:"base"`
	FilesChanged  []string `json:"files_changed"`
	DraftPreviews []string `json:"draft_previews"`
	TaintLevel    int      `json:"taint_level"`
	RuleID        string   `json:"rule_id"`
	ResidualCount int      `json:"residual_count"`
	DisplayDigest string   `json:"display_digest"`
	SummaryDigest string   `json:"summary_digest"`
}

// JudgeProof is the signed verification proof for a candidate branch.
type JudgeProof struct {
	JudgeID         string     `json:"judge_id"`
	Revision        string     `json:"revision,omitempty"`
	Base            string     `json:"base"`
	GoalID          string     `json:"goal_id,omitempty"`
	GoalDigest      string     `json:"goal_digest,omitempty"`
	RuleSuiteDigest string     `json:"rule_suite_digest,omitempty"`
	EvidenceDigest  string     `json:"evidence_digest,omitempty"`
	DiffDigest      string     `json:"diff_digest"`
	DraftDigest     string     `json:"draft_digest"`
	ProposalDigest  string     `json:"proposal_digest"`
	Brief           JudgeBrief `json:"brief"`
	ProbeOutput     string     `json:"probe_output"`
	SignatureHex    string     `json:"signature_hex"`
	VerifiedAt      time.Time  `json:"verified_at"`
}

// CandidateSummary describes one verified candidate awaiting Ring Seal collapse.
type CandidateSummary struct {
	BranchID     string     `json:"branch_id"`
	GoalID       string     `json:"goal_id"`
	ComposedFrom []string   `json:"composed_from,omitempty"`
	Proof        JudgeProof `json:"proof"`
	ReadSet      []string   `json:"read_set,omitempty"`
	ReadSetKnown bool       `json:"read_set_known"`
}

// PendingResponse mirrors GET /v2/pending from boled.
type PendingResponse struct {
	Revision    string             `json:"revision"`
	Base        string             `json:"base"`
	Candidates  []CandidateSummary `json:"candidates"`
	Obligations []any              `json:"obligations"`
}

// RingSeal is the Edge Ring WebCrypto signature authorizing Point-A collapse.
type RingSeal struct {
	RingID         string `json:"ring_id"`
	Revision       string `json:"revision"`
	Base           string `json:"base"`
	ProposalDigest string `json:"proposal_digest"`
	ProofSigHex    string `json:"proof_sig_hex"`
	PolicyVersion  string `json:"policy_version"`
	DisplayDigest  string `json:"display_digest"`
	SummaryDigest  string `json:"summary_digest"`
	ApprovalID     string `json:"approval_id"`
	ExpiresAt      string `json:"expires_at"`
	SignatureHex   string `json:"signature_hex"`
	SealedAt       string `json:"sealed_at"`
}

// CollapseRequest is the payload for POST /v2/collapse.
type CollapseRequest struct {
	RepoDir  string   `json:"repo_dir"`
	TxID     string   `json:"tx_id,omitempty"`
	BranchID string   `json:"branch_id"`
	Seal     RingSeal `json:"seal"`
}

// ObserveRequest is the payload for POST /v2/gate/observe.
type ObserveRequest struct {
	RepoDir   string `json:"repo_dir"`
	BoxID     string `json:"box_id"`
	Connector string `json:"connector"`
	Target    string `json:"target"`
}

// ObserveResponse mirrors POST /v2/gate/observe from boled.
type ObserveResponse struct {
	ProvenanceSHA256 string `json:"provenance_sha256"`
	TaintWatermark   int    `json:"taint_watermark"`
	Data             string `json:"data"`
}

// StageRequest is the payload for POST /v2/gate/stage.
type StageRequest struct {
	RepoDir   string          `json:"repo_dir"`
	BoxID     string          `json:"box_id"`
	Connector string          `json:"connector"`
	Operation string          `json:"operation"`
	Target    string          `json:"target"`
	SlotKey   string          `json:"slot_key,omitempty"`
	Payload   json.RawMessage `json:"payload"`
}

// DraftResponse mirrors POST /v2/gate/stage from boled.
type DraftResponse struct {
	ID             string         `json:"id"`
	Seq            uint64         `json:"seq"`
	BoxID          string         `json:"box_id"`
	Connector      string         `json:"connector"`
	Operation      string         `json:"operation"`
	Target         string         `json:"target"`
	SlotKey        string         `json:"slot_key,omitempty"`
	IdempotencyKey string         `json:"idempotency_key"`
	PayloadSHA256  string         `json:"payload_sha256"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	Status         string         `json:"status"`
	Receipt        string         `json:"receipt,omitempty"`
	CreatedAt      string         `json:"created_at"`
}

// CancelResponse mirrors POST /v2/gate/cancel from boled.
type CancelResponse struct {
	Status   string `json:"status"`
	ActionID string `json:"action_id"`
}

// DispatchRequest is the payload for POST /v2/gate/dispatch.
type DispatchRequest struct {
	RepoDir  string `json:"repo_dir"`
	TxID     string `json:"tx_id,omitempty"`
	ActionID string `json:"action_id,omitempty"`
}

// CollapseResult mirrors POST /v2/gate/dispatch from boled.
type CollapseResult struct {
	TxID        string            `json:"tx_id"`
	NewRevision int64             `json:"new_revision"`
	NewBase     string            `json:"new_base"`
	Receipts    map[string]string `json:"receipts,omitempty"`
	Errors      map[string]string `json:"errors,omitempty"`
}

// FileDiffView represents one file entry in GET /v2/diff from boled.
type FileDiffView struct {
	Path      string `json:"path"`
	Op        string `json:"op"`
	SHA256    string `json:"sha256"`
	OldSize   int64  `json:"old_size"`
	NewSize   int64  `json:"new_size"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
	Binary    bool   `json:"binary"`
	Truncated bool   `json:"truncated"`
	Note      string `json:"note,omitempty"`
	Unified   string `json:"unified,omitempty"`
}

// DiffResponse mirrors GET /v2/diff from boled.
type DiffResponse struct {
	BranchID       string         `json:"branch_id"`
	Revision       string         `json:"revision"`
	Base           string         `json:"base"`
	DiffDigest     string         `json:"diff_digest"`
	ProposalDigest string         `json:"proposal_digest"`
	TotalFiles     int            `json:"total_files"`
	TotalAdditions int            `json:"total_additions"`
	TotalDeletions int            `json:"total_deletions"`
	Truncated      bool           `json:"truncated"`
	Files          []FileDiffView `json:"files"`
}

// DiscardRequest is the payload for POST /v2/discard.
type DiscardRequest struct {
	RepoDir  string `json:"repo_dir"`
	BranchID string `json:"branch_id"`
	Reason   string `json:"reason,omitempty"`
}

// DiscardResponse mirrors POST /v2/discard from boled.
type DiscardResponse struct {
	Status   string `json:"status"`
	BranchID string `json:"branch_id"`
}

// GateSessionRequest is the payload for POST /v2/gate/sessions.
type GateSessionRequest struct {
	RepoDir    string `json:"repo_dir,omitempty"`
	SessionID  string `json:"session_id,omitempty"`
	TTLSeconds int64  `json:"ttl_seconds,omitempty"`
}

// GateSessionReceipt mirrors POST /v2/gate/sessions from boled.
type GateSessionReceipt struct {
	SessionID      string `json:"session_id"`
	Token          string `json:"token"`
	RepoDir        string `json:"repo_dir"`
	GateURL        string `json:"gate_url,omitempty"`
	ExpiresAt      string `json:"expires_at"`
	TTLSeconds     int    `json:"ttl_seconds"`
	TaintWatermark int    `json:"taint_watermark"`
}

// RevokeGateSessionRequest is the payload for DELETE /v2/gate/sessions.
type RevokeGateSessionRequest struct {
	Token string `json:"token"`
}

// RevokeGateSessionResponse mirrors DELETE /v2/gate/sessions from boled.
type RevokeGateSessionResponse struct {
	Status  string `json:"status"`
	Revoked bool   `json:"revoked"`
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
