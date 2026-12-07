// SPDX-License-Identifier: Apache-2.0

package launcherchan

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
)

func TestRoundTripMessages(t *testing.T) {
	msgs := []Message{
		{
			ProtocolVersion: ProtocolVersion,
			Type:            TypeReady,
			Ready: &ReadyReport{
				Version:       "0.60.0",
				SchemaVersion: 18,
				Serving:       true,
				Healthy:       true,
				Checks:        ReadyChecks{Schema: true, RootKEK: true, Installation: true},
			},
		},
		{ProtocolVersion: ProtocolVersion, Type: TypeOpen},
		{ProtocolVersion: ProtocolVersion, Type: TypeHealthReq},
		{
			ProtocolVersion: ProtocolVersion,
			Type:            TypeHealthResp,
			Health: &HealthCheck{
				Healthy:       true,
				Serving:       true,
				Version:       "0.60.0",
				SchemaVersion: 18,
				Checks:        ReadyChecks{Schema: true, RootKEK: true, Installation: true},
			},
		},
		{ProtocolVersion: ProtocolVersion, Type: TypeStop},
		{ProtocolVersion: ProtocolVersion, Type: TypeStopAck},
	}

	var buf bytes.Buffer
	for _, m := range msgs {
		if err := WriteMessage(&buf, m); err != nil {
			t.Fatalf("WriteMessage(%s): %v", m.Type, err)
		}
	}
	for i, want := range msgs {
		got, err := ReadMessage(&buf)
		if err != nil {
			t.Fatalf("ReadMessage[%d]: %v", i, err)
		}
		if got.ProtocolVersion != want.ProtocolVersion || got.Type != want.Type {
			t.Fatalf("msg[%d] got %+v, want %+v", i, got, want)
		}
	}
}

func TestProtocolErrorHandling(t *testing.T) {
	frame := func(payload []byte) []byte {
		out := make([]byte, 4+len(payload))
		binary.BigEndian.PutUint32(out[:4], uint32(len(payload)))
		copy(out[4:], payload)
		return out
	}

	t.Run("version mismatch", func(t *testing.T) {
		raw := frame([]byte(`{"v":2,"type":"open"}`))
		if _, err := ReadMessage(bytes.NewReader(raw)); !errors.Is(err, ErrVersionMismatch) {
			t.Fatalf("got %v, want ErrVersionMismatch", err)
		}
		var buf bytes.Buffer
		if err := WriteMessage(&buf, Message{ProtocolVersion: 2, Type: TypeOpen}); !errors.Is(err, ErrVersionMismatch) {
			t.Fatalf("WriteMessage v2: got %v, want ErrVersionMismatch", err)
		}
	})

	t.Run("short read in header", func(t *testing.T) {
		if _, err := ReadMessage(bytes.NewReader([]byte{0x00, 0x00})); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("got %v, want ErrUnexpectedEOF", err)
		}
	})

	t.Run("short read in payload", func(t *testing.T) {
		raw := make([]byte, 4+3)
		binary.BigEndian.PutUint32(raw[:4], 50)
		copy(raw[4:], []byte(`{"v`))
		if _, err := ReadMessage(bytes.NewReader(raw)); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("got %v, want ErrUnexpectedEOF", err)
		}
	})

	t.Run("zero length and oversized frame", func(t *testing.T) {
		zero := make([]byte, 4)
		if _, err := ReadMessage(bytes.NewReader(zero)); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("zero length: got %v, want ErrFrameTooLarge", err)
		}
		big := make([]byte, 4)
		binary.BigEndian.PutUint32(big, MaxFrameBytes+1)
		if _, err := ReadMessage(bytes.NewReader(big)); !errors.Is(err, ErrFrameTooLarge) {
			t.Fatalf("oversized: got %v, want ErrFrameTooLarge", err)
		}
	})

	t.Run("garbage payload", func(t *testing.T) {
		for _, bad := range [][]byte{
			[]byte(`not json at all`),
			[]byte(`{"v":1,"type":"open","unknown":true}`),
			[]byte(`{"v":1,"type":"bogus"}`),
			[]byte(`{"v":1,"type":"ready"}`),
			[]byte(`{"v":1,"type":"health_result"}`),
			[]byte(`{"v":1,"type":"open"}{"v":1,"type":"open"}`),
		} {
			if _, err := ReadMessage(bytes.NewReader(frame(bad))); !errors.Is(err, ErrProtocol) {
				t.Errorf("payload %q: got %v, want ErrProtocol", string(bad), err)
			}
		}
	})
}
