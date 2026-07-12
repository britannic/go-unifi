package unifi_test

import (
	"context"
	"testing"
)

func loginOK(t *testing.T, c interface {
	Login(context.Context, string, string) error
}) {
	t.Helper()
	if err := c.Login(context.Background(), "u", "p"); err != nil {
		t.Fatalf("Login: %v", err)
	}
}

func TestAuthUserByMACEmptyDataIsSuccess(t *testing.T) {
	c, _ := newMockClient(t, mockOpts{stamgrBody: `{"meta":{"rc":"ok"},"data":[]}`})
	loginOK(t, c)
	if err := c.AuthUserByMAC(context.Background(), "default", "60", "aa:bb", "cc:dd"); err != nil {
		t.Errorf("want nil on rc:ok + empty data, got %v", err)
	}
}

func TestAuthUserByMACOneUserIsSuccess(t *testing.T) {
	c, _ := newMockClient(t, mockOpts{stamgrBody: `{"meta":{"rc":"ok"},"data":[{}]}`})
	loginOK(t, c)
	if err := c.AuthUserByMAC(context.Background(), "default", "60", "aa:bb", "cc:dd"); err != nil {
		t.Errorf("want nil on rc:ok + 1 user, got %v", err)
	}
}

func TestAuthUserByMACErrorEnvelopePassesThrough(t *testing.T) {
	c, _ := newMockClient(t, mockOpts{
		stamgrStatus: 400,
		stamgrBody:   `{"meta":{"rc":"error","msg":"api.err.NoSuchMAC"}}`,
	})
	loginOK(t, c)
	if err := c.AuthUserByMAC(context.Background(), "default", "60", "aa:bb", "cc:dd"); err == nil {
		t.Error("want the underlying API error on an error envelope, got nil")
	}
}
