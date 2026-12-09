package grpchelper

import (
	"testing"

	"github.com/rs/zerolog"
)

func TestNewServer(t *testing.T) {
	logger := zerolog.Nop()
	server, err := NewServer("127.0.0.1:0", nil, []string{"example.com"}, &logger)
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	defer func() {
		_ = server.Shutdown()
	}()

	addr := server.GetAddr()
	if addr == "" {
		t.Fatal("expected non-empty server address")
	}

	server.Startup()
}
