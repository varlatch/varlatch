// SPDX-License-Identifier: Apache-2.0

// Package launcherchan defines the versioned private channel protocol between
// the container launcher (go/cmd/launcher) and its supervised varlatchd child,
// along with the display-only launcher-status.json schema read by doctor
// (ADR-0076 Decisions 6, 7, 11).
//
// Wire framing: 4-byte unsigned big-endian payload length followed by exactly
// that many bytes of UTF-8 JSON. Payloads are bounded to MaxFrameBytes.
package launcherchan

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	// EnvFD is the environment variable carrying the inherited socketpair
	// file descriptor number from the launcher to varlatchd.
	EnvFD = "VARLATCH_LAUNCHER_FD"

	// ProtocolVersion is the only wire protocol version spoken by L2a.
	ProtocolVersion = 1

	// MaxFrameBytes bounds any single frame read from or written to the
	// private channel.
	MaxFrameBytes = 64 << 10
)

// Message types exchanged over the private channel.
const (
	TypeReady      = "ready"         // child -> launcher: started held, reporting version/schema/checks
	TypeOpen       = "open"          // launcher -> child: lift the hold and serve normally
	TypeStatus     = "status"        // launcher -> child: updated authoritative launcher status
	TypeHealthReq  = "health"        // launcher -> child: request current health status
	TypeHealthResp = "health_result" // child -> launcher: health check result
	TypeStop       = "stop"          // launcher -> child: graceful shutdown request
	TypeStopAck    = "stop_ack"      // child -> launcher: acknowledgement of stop
)

var (
	// ErrVersionMismatch indicates a frame carrying a protocol version other
	// than ProtocolVersion.
	ErrVersionMismatch = errors.New("launcherchan: protocol version mismatch")

	// ErrFrameTooLarge indicates a frame length of zero or above MaxFrameBytes.
	ErrFrameTooLarge = errors.New("launcherchan: frame length out of bounds")

	// ErrProtocol indicates malformed JSON, unknown fields, or an unknown
	// message type.
	ErrProtocol = errors.New("launcherchan: malformed protocol message")
)

// Message is one length-prefixed JSON frame on the private channel.
type Message struct {
	ProtocolVersion int           `json:"v"`
	Type            string        `json:"type"`
	Ready           *ReadyReport  `json:"ready,omitempty"`
	Health          *HealthCheck  `json:"health,omitempty"`
	UpgradeAudit    *UpgradeAudit `json:"upgradeAudit,omitempty"`
	Status          *Status       `json:"status,omitempty"`
}

// UpgradeAudit carries launcher-authoritative facts from runtime/record.json
// over TypeOpen so the newly committed varlatchd records `installation.upgraded`
// with source "launcher" without trusting anything in the data volume
// (ADR-0076 Decision 6 step 10).
type UpgradeAudit struct {
	OperationID       string `json:"operationId"`
	RequestID         string `json:"requestId,omitempty"`
	Class             string `json:"class,omitempty"`
	AcceptVersion     string `json:"acceptVersion,omitempty"`
	AcceptUsedAt      string `json:"acceptUsedAt,omitempty"`
	From              string `json:"from"`
	To                string `json:"to"`
	FloorBefore       string `json:"floorBefore,omitempty"`
	FloorAfter        string `json:"floorAfter,omitempty"`
	VarlatchSHA256    string `json:"varlatchSha256"`
	VarlatchdSHA256   string `json:"varlatchdSha256"`
	ReleaseJSONSHA256 string `json:"releaseJsonSha256,omitempty"`
	SumsSHA256        string `json:"sumsSha256,omitempty"`
	SnapshotArchiveID string `json:"snapshotArchiveId,omitempty"`
	SnapshotSHA256    string `json:"snapshotSha256,omitempty"`
	StartedAt         string `json:"startedAt,omitempty"`
	FinishedAt        string `json:"finishedAt,omitempty"`
	// Offsite is "waived" when the admin confirmed upgrading without an
	// off-site copy (0.62.0); empty otherwise, so an older varlatchd that
	// decodes strictly never sees it unless it filed the waiver itself.
	Offsite string `json:"offsite,omitempty"`
}

// OffsiteWaived is the Offsite value of an operation the admin confirmed
// without an off-site copy.
const OffsiteWaived = "waived"

// ReadyChecks is the set of readiness checks varlatchd reports.
type ReadyChecks struct {
	Schema       bool `json:"schema"`
	RootKEK      bool `json:"rootKek"`
	Installation bool `json:"installation"`
}

// ReadyReport is sent by varlatchd once its listener is serving (held) so the
// launcher can inspect its version, schema, and checks before sending open.
type ReadyReport struct {
	Version       string      `json:"version"`
	SchemaVersion int64       `json:"schemaVersion"`
	Serving       bool        `json:"serving"`
	Healthy       bool        `json:"healthy"`
	Checks        ReadyChecks `json:"checks"`
	Maintenance   bool        `json:"maintenance,omitempty"`
	Error         string      `json:"error,omitempty"`
}

// HealthCheck is varlatchd's answer to TypeHealthReq.
type HealthCheck struct {
	Healthy       bool        `json:"healthy"`
	Serving       bool        `json:"serving"`
	Version       string      `json:"version"`
	SchemaVersion int64       `json:"schemaVersion"`
	Checks        ReadyChecks `json:"checks"`
	Maintenance   bool        `json:"maintenance,omitempty"`
	Held          bool        `json:"held,omitempty"`
	Detail        string      `json:"detail,omitempty"`
}

// WriteMessage encodes msg with a 4-byte big-endian length prefix and writes
// the complete frame to w.
func WriteMessage(w io.Writer, msg Message) error {
	if msg.ProtocolVersion == 0 {
		msg.ProtocolVersion = ProtocolVersion
	}
	if msg.ProtocolVersion != ProtocolVersion {
		return fmt.Errorf("%w: got %d, want %d", ErrVersionMismatch, msg.ProtocolVersion, ProtocolVersion)
	}
	if !validType(msg.Type) {
		return fmt.Errorf("%w: unknown type %q", ErrProtocol, msg.Type)
	}
	payload, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("launcherchan: marshal: %w", err)
	}
	if len(payload) == 0 || len(payload) > MaxFrameBytes {
		return fmt.Errorf("%w: %d bytes (max %d)", ErrFrameTooLarge, len(payload), MaxFrameBytes)
	}
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	_, err = w.Write(frame)
	return err
}

// ReadMessage reads one length-prefixed JSON frame from r and validates its
// length, JSON structure, protocol version, and message type.
func ReadMessage(r io.Reader) (Message, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Message{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrameBytes {
		return Message{}, fmt.Errorf("%w: %d bytes (max %d)", ErrFrameTooLarge, n, MaxFrameBytes)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return Message{}, err
	}
	var msg Message
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&msg); err != nil {
		return Message{}, fmt.Errorf("%w: %v", ErrProtocol, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Message{}, fmt.Errorf("%w: trailing data after JSON value", ErrProtocol)
	}
	if msg.ProtocolVersion != ProtocolVersion {
		return Message{}, fmt.Errorf("%w: got %d, want %d", ErrVersionMismatch, msg.ProtocolVersion, ProtocolVersion)
	}
	if !validType(msg.Type) {
		return Message{}, fmt.Errorf("%w: unknown type %q", ErrProtocol, msg.Type)
	}
	if msg.Type == TypeReady && msg.Ready == nil {
		return Message{}, fmt.Errorf("%w: ready message missing ready payload", ErrProtocol)
	}
	if msg.Type == TypeHealthResp && msg.Health == nil {
		return Message{}, fmt.Errorf("%w: health_result message missing health payload", ErrProtocol)
	}
	if msg.Type == TypeStatus && msg.Status == nil {
		return Message{}, fmt.Errorf("%w: status message missing status payload", ErrProtocol)
	}
	return msg, nil
}

func validType(t string) bool {
	switch t {
	case TypeReady, TypeOpen, TypeStatus, TypeHealthReq, TypeHealthResp, TypeStop, TypeStopAck:
		return true
	default:
		return false
	}
}
