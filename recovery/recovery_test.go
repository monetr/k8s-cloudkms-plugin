package recovery

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
)

func TestWrapUnwrap(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{0x42}, 32)

	wrapped, err := Wrap(identity.Recipient(), seed)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if wrapped[0] != formatVersion {
		t.Fatalf("first byte is %d, want the format version %d", wrapped[0], formatVersion)
	}
	result, err := Unwrap(identity, wrapped)
	if err != nil {
		t.Fatalf("Unwrap: %v", err)
	}
	if !bytes.Equal(result, seed) {
		t.Fatalf("got %x, want %x", result, seed)
	}
}

func TestUnwrap(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		_, err = Unwrap(identity, nil)
		if err == nil || !strings.Contains(err.Error(), "empty") {
			t.Fatalf("got %v, want an error about an empty annotation", err)
		}
	})

	t.Run("unknown format version", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		wrapped, err := Wrap(identity.Recipient(), []byte("seed"))
		if err != nil {
			t.Fatal(err)
		}
		wrapped[0] = 2
		_, err = Unwrap(identity, wrapped)
		if err == nil || !strings.Contains(err.Error(), "unknown recovery annotation format 2") {
			t.Fatalf("got %v, want an error about format 2", err)
		}
	})

	t.Run("wrong identity", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		other, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		wrapped, err := Wrap(identity.Recipient(), []byte("seed"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Unwrap(other, wrapped); err == nil {
			t.Fatal("expected an error decrypting with a different identity")
		}
	})
}

func TestLoadRecipient(t *testing.T) {
	t.Run("post-quantum recipient", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "recovery.age.pub")
		if err := os.WriteFile(path, []byte(identity.Recipient().String()+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		result, err := LoadRecipient(path)
		if err != nil {
			t.Fatalf("LoadRecipient: %v", err)
		}
		if result.String() != identity.Recipient().String() {
			t.Fatalf("got %s, want %s", result, identity.Recipient())
		}
	})

	t.Run("comments are ignored", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "recovery.age.pub")
		content := "# recovery key for the cluster\n\n" + identity.Recipient().String() + "\n"
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRecipient(path); err != nil {
			t.Fatalf("LoadRecipient: %v", err)
		}
	})

	t.Run("classic X25519 recipient", func(t *testing.T) {
		identity, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "recovery.age.pub")
		if err := os.WriteFile(path, []byte(identity.Recipient().String()+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRecipient(path); err == nil {
			t.Fatal("expected an error for a non post-quantum recipient")
		}
	})

	t.Run("two recipients", func(t *testing.T) {
		first, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		second, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "recovery.age.pub")
		content := first.Recipient().String() + "\n" + second.Recipient().String() + "\n"
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err = LoadRecipient(path)
		if err == nil || !strings.Contains(err.Error(), "exactly one") {
			t.Fatalf("got %v, want an error about exactly one recipient", err)
		}
	})

	t.Run("empty file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "recovery.age.pub")
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRecipient(path); err == nil {
			t.Fatal("expected an error for an empty file")
		}
	})

	t.Run("missing file", func(t *testing.T) {
		if _, err := LoadRecipient(filepath.Join(t.TempDir(), "missing")); err == nil {
			t.Fatal("expected an error for a missing file")
		}
	})
}

func TestLoadIdentity(t *testing.T) {
	t.Run("age-keygen output", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "recovery.age.key")
		content := "# created: 2026-12-17T00:00:00Z\n" +
			"# public key: " + identity.Recipient().String() + "\n" +
			identity.String() + "\n"
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		result, err := LoadIdentity(path)
		if err != nil {
			t.Fatalf("LoadIdentity: %v", err)
		}
		if result.String() != identity.String() {
			t.Fatal("loaded a different identity")
		}
	})

	t.Run("classic X25519 identity", func(t *testing.T) {
		identity, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "recovery.age.key")
		if err := os.WriteFile(path, []byte(identity.String()+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = LoadIdentity(path)
		if err == nil || !strings.Contains(err.Error(), "AGE-SECRET-KEY-PQ-1") {
			t.Fatalf("got %v, want an error about a post-quantum identity", err)
		}
	})

	t.Run("two identities", func(t *testing.T) {
		first, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		second, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "recovery.age.key")
		content := first.String() + "\n" + second.String() + "\n"
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err = LoadIdentity(path)
		if err == nil || !strings.Contains(err.Error(), "exactly one") {
			t.Fatalf("got %v, want an error about exactly one identity", err)
		}
	})

	t.Run("garbage does not end up in the error", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "recovery.age.key")
		if err := os.WriteFile(path, []byte("AGE-SECRET-KEY-PQ-1NOTAREALKEY\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadIdentity(path)
		if err == nil || strings.Contains(err.Error(), "NOTAREALKEY") {
			t.Fatalf("got %v, want an error without the file's contents", err)
		}
	})
}

func TestCheckIdentity(t *testing.T) {
	t.Run("matching", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckIdentity(identity, identity.Recipient()); err != nil {
			t.Fatalf("CheckIdentity: %v", err)
		}
	})

	t.Run("different key", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		other, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		err = CheckIdentity(identity, other.Recipient())
		if err == nil || !strings.Contains(err.Error(), Fingerprint(other.Recipient())) {
			t.Fatalf("got %v, want an error naming the configured fingerprint", err)
		}
	})
}

// Terraform's recovery_recipient_fingerprint output is
// substr(sha256(recipient), 0, 16), so this has to stay the same. The expected
// value came from `printf '%s' "$recipient" | sha256sum | cut -c1-16` on this
// identity's recipient.
func TestFingerprint(t *testing.T) {
	identity, err := age.ParseHybridIdentity("AGE-SECRET-KEY-PQ-16RW5SX7F4D86T4AN2P4PPRVMTKWXDLFGR2AQR5ZGYSVKYAY37QKSWAQC53")
	if err != nil {
		t.Fatal(err)
	}

	result := Fingerprint(identity.Recipient())
	if result != "59f8d967b5437632" {
		t.Fatalf("got %s, want 59f8d967b5437632", result)
	}
}
