package proto

import (
	"bytes"
	"strings"
	"testing"
)

func TestWriteReadMsg(t *testing.T) {
	msg := &ControlMsg{
		Type:     TypeAuth,
		Token:    "rift_abc123",
		Port:     3000,
		Proto:    ProtoHTTP,
		Name:     "myapp",
		TunnelID: 42,
	}

	var buf bytes.Buffer
	if err := WriteMsg(&buf, msg); err != nil {
		t.Fatalf("WriteMsg: %v", err)
	}

	got, err := ReadMsg(&buf)
	if err != nil {
		t.Fatalf("ReadMsg: %v", err)
	}
	if got.Type != msg.Type {
		t.Errorf("Type = %q, want %q", got.Type, msg.Type)
	}
	if got.Token != msg.Token {
		t.Errorf("Token = %q, want %q", got.Token, msg.Token)
	}
	if got.Port != msg.Port {
		t.Errorf("Port = %d, want %d", got.Port, msg.Port)
	}
	if got.Name != msg.Name {
		t.Errorf("Name = %q, want %q", got.Name, msg.Name)
	}
	if got.TunnelID != msg.TunnelID {
		t.Errorf("TunnelID = %d, want %d", got.TunnelID, msg.TunnelID)
	}
}

func TestWriteReadHeader(t *testing.T) {
	hdr := TunnelHeader{TunnelID: 12345}
	var buf bytes.Buffer
	if err := WriteHeader(&buf, hdr); err != nil {
		t.Fatalf("WriteHeader: %v", err)
	}
	if buf.Len() != 8 {
		t.Fatalf("header length = %d, want 8", buf.Len())
	}
	got, err := ReadHeader(&buf)
	if err != nil {
		t.Fatalf("ReadHeader: %v", err)
	}
	if got.TunnelID != hdr.TunnelID {
		t.Errorf("TunnelID = %d, want %d", got.TunnelID, hdr.TunnelID)
	}
}

func TestMsgTooLarge(t *testing.T) {
	var buf bytes.Buffer
	// Write a length prefix claiming 2MB — exceeds 1MB cap.
	buf.Write([]byte{0x00, 0x20, 0x00, 0x00})
	_, err := ReadMsg(&buf)
	if err == nil {
		t.Fatal("expected error for oversized message")
	}
	if !strings.Contains(err.Error(), "too large") {
		t.Errorf("expected 'too large' error, got: %v", err)
	}
}

func TestWireEncodingContainsFullToken(t *testing.T) {
	token := "rift_" + strings.Repeat("a", 64)
	msg := &ControlMsg{Type: TypeAuth, Token: token}
	var buf bytes.Buffer
	if err := WriteMsg(&buf, msg); err != nil {
		t.Fatalf("WriteMsg: %v", err)
	}
	if !strings.Contains(buf.String(), token) {
		t.Error("wire encoding must contain full unredacted token")
	}
}
