package fulfillment

import (
	"context"
	"errors"
	"testing"
	"time"
)

type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error) { return 0, f.err }

func TestRandomHexIDPropagatesRandReadError(t *testing.T) {
	orig := randReader
	sentinel := errors.New("entropy source exhausted")
	randReader = failingReader{err: sentinel}
	defer func() { randReader = orig }()

	if _, err := randomHexID(12); !errors.Is(err, sentinel) {
		t.Fatalf("randomHexID error = %v, want %v", err, sentinel)
	}

	store := NewMemoryLicenseKeyStore()
	ctx := context.Background()

	if _, err := store.AddPoolKeys(ctx, "b1", []string{"KEY-A"}, 1); !errors.Is(err, sentinel) {
		t.Fatalf("AddPoolKeys error = %v, want %v", err, sentinel)
	}
	if _, err := store.CreateAssignedKey(ctx, "b1", "ord1", "KEY-B", 1, nil); !errors.Is(err, sentinel) {
		t.Fatalf("CreateAssignedKey error = %v, want %v", err, sentinel)
	}
	if _, err := store.AssignOrCreateWebhookKey(ctx, "b1", "ord1", "KEY-C", 1, nil); !errors.Is(err, sentinel) {
		t.Fatalf("AssignOrCreateWebhookKey error = %v, want %v", err, sentinel)
	}

	// Restore reader briefly to create a key, then fail again during ActivateDevice.
	randReader = orig
	if _, err := store.CreateAssignedKey(ctx, "b1", "ord1", "KEY-D", 2, nil); err != nil {
		t.Fatalf("setup CreateAssignedKey: %v", err)
	}
	randReader = failingReader{err: sentinel}
	if _, _, _, err := store.ActivateDevice(ctx, "KEY-D", "inst-1", "Mac", "", "", time.Now()); !errors.Is(err, sentinel) {
		t.Fatalf("ActivateDevice error = %v, want %v", err, sentinel)
	}
}
