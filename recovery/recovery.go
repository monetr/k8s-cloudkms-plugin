// Package recovery keeps a second copy of each KMS v2 DEK seed, encrypted to an
// offline age post-quantum key. If Cloud KMS is ever unusable for good, the
// plugin can be started with the age identity and decrypt every object written
// while the recipient was configured, without Google.
package recovery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"

	"filippo.io/age"
)

// Annotation holds the seed encrypted to the age recovery key. KMS v2
// annotations are meant for this, the KEP lists recovery as one of their uses.
// They are stored in plaintext so the plugin has to encrypt what it puts there,
// and the apiserver hands them back on every Decrypt.
// https://github.com/kubernetes/enhancements/blob/18a70e7449b40677daa0a50c7bd5dd29aea00855/keps/sig-auth/3299-kms-v2-improvements/README.md#proposal
//
// This key is written into every object and can never change. The apiserver
// requires it to be a fully qualified domain name, it does not have to resolve.
const Annotation = "age-recovery.k8s-cloudkms-plugin.monetr.app"

// formatVersion is the first byte of every annotation value, followed by the
// binary age ciphertext of the seed.
const formatVersion byte = 1

// LoadRecipient reads the single age recipient in path. Only post-quantum
// recipients are accepted. Snapshots of etcd can live for years, and age itself
// deprecated X25519 only keys for that reason.
// https://github.com/FiloSottile/age/releases/tag/v1.4.0
func LoadRecipient(path string) (*age.HybridRecipient, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read recovery recipient: %w", err)
	}
	recipients, err := age.ParsePostQuantumRecipients(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("invalid recovery recipient in %s: %w", path, err)
	}
	if len(recipients) != 1 {
		return nil, fmt.Errorf("%s must contain exactly one age recipient, found %d", path, len(recipients))
	}
	recipient, ok := recipients[0].(*age.HybridRecipient)
	if !ok {
		return nil, fmt.Errorf("%s does not contain an age1pq1 recipient", path)
	}
	return recipient, nil
}

// LoadIdentity reads the single age post-quantum identity in path.
func LoadIdentity(path string) (*age.HybridIdentity, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read recovery identity: %w", err)
	}
	identities, err := age.ParseIdentities(bytes.NewReader(data))
	if err != nil {
		// Don't wrap this one, the parse error can include part of the key.
		return nil, fmt.Errorf("invalid recovery identity in %s", path)
	}
	if len(identities) != 1 {
		return nil, fmt.Errorf("%s must contain exactly one age identity, found %d", path, len(identities))
	}
	identity, ok := identities[0].(*age.HybridIdentity)
	if !ok {
		return nil, fmt.Errorf("%s does not contain an AGE-SECRET-KEY-PQ-1 identity", path)
	}
	return identity, nil
}

// CheckIdentity returns an error if identity can't decrypt what was encrypted
// to recipient.
func CheckIdentity(identity *age.HybridIdentity, recipient *age.HybridRecipient) error {
	if identity.Recipient().String() != recipient.String() {
		return fmt.Errorf("recovery identity is for %s, not the configured recipient %s",
			Fingerprint(identity.Recipient()), Fingerprint(recipient))
	}
	return nil
}

// Fingerprint is a short, stable name for a recipient: the first 8 bytes of the
// SHA-256 of its string form, in hex. Terraform's
// recovery_recipient_fingerprint output computes the same thing.
func Fingerprint(recipient *age.HybridRecipient) string {
	sum := sha256.Sum256([]byte(recipient.String()))
	return hex.EncodeToString(sum[:8])
}

// Wrap encrypts seed to recipient, for storing in the Annotation.
func Wrap(recipient *age.HybridRecipient, seed []byte) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteByte(formatVersion)
	w, err := age.Encrypt(&buf, recipient)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt to the recovery recipient: %w", err)
	}
	if _, err := w.Write(seed); err != nil {
		return nil, fmt.Errorf("failed to encrypt to the recovery recipient: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("failed to encrypt to the recovery recipient: %w", err)
	}
	return buf.Bytes(), nil
}

// Unwrap decrypts a value written by Wrap.
func Unwrap(identity *age.HybridIdentity, blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, errors.New("recovery annotation is empty")
	}
	if blob[0] != formatVersion {
		return nil, fmt.Errorf("unknown recovery annotation format %d", blob[0])
	}
	r, err := age.Decrypt(bytes.NewReader(blob[1:]), identity)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt the recovery annotation: %w", err)
	}
	seed, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt the recovery annotation: %w", err)
	}
	return seed, nil
}
