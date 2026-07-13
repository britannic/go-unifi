package unifi_test

import (
	"context"
	"errors"
	"testing"

	"github.com/britannic/go-unifi/unifi"
)

func loginOK(t *testing.T, c interface {
	Login(ctx context.Context, user, pass string) error
},
) {
	t.Helper()
	if err := c.Login(context.Background(), "u", "p"); err != nil {
		t.Fatalf("Login: %v", err)
	}
}

func TestAuthUserByMACEmptyDataIsSuccess(t *testing.T) {
	t.Parallel()

	c, _ := newMockClient(t, mockOpts{stamgrBody: `{"meta":{"rc":"ok"},"data":[]}`})
	loginOK(t, c)
	if err := c.AuthUserByMAC(context.Background(), "default", "60", "aa:bb", "cc:dd"); err != nil {
		t.Errorf("want nil on rc:ok + empty data, got %v", err)
	}
}

func TestAuthUserByMACOneUserIsSuccess(t *testing.T) {
	t.Parallel()

	c, _ := newMockClient(t, mockOpts{stamgrBody: `{"meta":{"rc":"ok"},"data":[{}]}`})
	loginOK(t, c)
	if err := c.AuthUserByMAC(context.Background(), "default", "60", "aa:bb", "cc:dd"); err != nil {
		t.Errorf("want nil on rc:ok + 1 user, got %v", err)
	}
}

func TestAuthUserByMACErrorEnvelopePassesThrough(t *testing.T) {
	t.Parallel()

	c, _ := newMockClient(t, mockOpts{
		stamgrStatus: 400,
		stamgrBody:   `{"meta":{"rc":"error","msg":"api.err.NoSuchMAC"}}`,
	})
	loginOK(t, c)
	err := c.AuthUserByMAC(context.Background(), "default", "60", "aa:bb", "cc:dd")
	if err == nil {
		t.Fatal("want the underlying API error on an error envelope, got nil")
	}
	var nfe *unifi.NotFoundError
	if errors.As(err, &nfe) {
		t.Error("API error was normalized to NotFoundError; want the underlying error passed through")
	}
}

func TestAuthUserByMACMultipleUsersIsNotFound(t *testing.T) {
	t.Parallel()

	c, _ := newMockClient(t, mockOpts{stamgrBody: `{"meta":{"rc":"ok"},"data":[{},{}]}`})
	loginOK(t, c)
	err := c.AuthUserByMAC(context.Background(), "default", "60", "aa:bb", "cc:dd")
	var nfe *unifi.NotFoundError
	if !errors.As(err, &nfe) {
		t.Errorf("want NotFoundError on rc:ok + >1 user, got %v", err)
	}
}
