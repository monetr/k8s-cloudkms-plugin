package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
	v2 "github.com/GoogleCloudPlatform/k8s-cloudkms-plugin/plugin/v2"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/api/cloudkms/v1"
	"google.golang.org/api/option"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/apimachinery/pkg/util/validation/field"

	"github.com/monetr/k8s-cloudkms-plugin/recovery"
)

// The apiserver's limits on what a KMS v2 plugin returns, copied from
// encryptedDEKSourceMaxSize, KeyIDMaxSize and annotationsMaxSize in
// https://github.com/kubernetes/kubernetes/blob/241d4f5fce8a3432b66fea88ee385d4ebd540687/staging/src/k8s.io/apiserver/pkg/storage/value/encrypt/envelope/kmsv2/envelope.go
const (
	apiserverCiphertextMaxSize  = 1 * 1024
	apiserverKeyIdMaxSize       = 1 * 1024
	apiserverAnnotationsMaxSize = 32 * 1024
)

const testKeyVersion = testKeyURI + "/cryptoKeyVersions/1"

// fakeCloudKMS serves Encrypt and Decrypt for testKeyURI. Its "ciphertext" is
// the plaintext with a prefix, which is enough to check that the plugin sends
// the right thing to the right key. It returns the paths of every call.
func fakeCloudKMS(t *testing.T) (*cloudkms.ProjectsLocationsKeyRingsCryptoKeysService, func() []string) {
	var lock sync.Mutex
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lock.Lock()
		calls = append(calls, r.URL.Path)
		lock.Unlock()
		var body struct {
			Plaintext  string `json:"plaintext"`
			Ciphertext string `json:"ciphertext"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("bad request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/v1/" + testKeyURI + ":encrypt":
			plain, _ := base64.StdEncoding.DecodeString(body.Plaintext)
			json.NewEncoder(w).Encode(map[string]string{
				"name":       testKeyVersion,
				"ciphertext": base64.StdEncoding.EncodeToString(append([]byte("kms:"), plain...)),
			})
		case "/v1/" + testKeyURI + ":decrypt":
			cipher, _ := base64.StdEncoding.DecodeString(body.Ciphertext)
			json.NewEncoder(w).Encode(map[string]string{
				"plaintext": base64.StdEncoding.EncodeToString(bytes.TrimPrefix(cipher, []byte("kms:"))),
			})
		default:
			t.Errorf("unexpected Cloud KMS call %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	kms, err := cloudkms.NewService(context.Background(), option.WithEndpoint(srv.URL), option.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return kms.Projects.Locations.KeyRings.CryptoKeys, func() []string {
		lock.Lock()
		defer lock.Unlock()
		return append([]string(nil), calls...)
	}
}

func unprotectedDecryptsCount(t *testing.T, reason string) float64 {
	var metric dto.Metric
	if err := unprotectedDecrypts.WithLabelValues(reason).Write(&metric); err != nil {
		t.Fatal(err)
	}
	return metric.GetCounter().GetValue()
}

// This is the whole point of the recovery key: a seed encrypted in normal
// mode can be decrypted in recovery mode without Cloud KMS.
func TestEscrowEncryptRecoveryDecrypt(t *testing.T) {
	identity, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	keys, _ := fakeCloudKMS(t)
	escrow := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, ""), identity.Recipient())
	seed := bytes.Repeat([]byte{0x42}, 32)

	encrypted, err := escrow.Encrypt(t.Context(), &v2.EncryptRequest{
		Uid:       "encrypt",
		Plaintext: seed,
	})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	recoveryMode := newRecoveryPlugin(identity, identity.Recipient())
	result, err := recoveryMode.Decrypt(t.Context(), &v2.DecryptRequest{
		Uid:         "decrypt",
		Ciphertext:  encrypted.Ciphertext,
		KeyId:       encrypted.KeyId,
		Annotations: encrypted.Annotations,
	})
	if err != nil {
		t.Fatalf("recovery Decrypt: %v", err)
	}
	if !bytes.Equal(result.Plaintext, seed) {
		t.Fatalf("got %x, want %x", result.Plaintext, seed)
	}

	// And normal mode still decrypts it with Cloud KMS.
	result, err = escrow.Decrypt(t.Context(), &v2.DecryptRequest{
		Uid:         "decrypt",
		Ciphertext:  encrypted.Ciphertext,
		KeyId:       encrypted.KeyId,
		Annotations: encrypted.Annotations,
	})
	if err != nil {
		t.Fatalf("escrow Decrypt: %v", err)
	}
	if !bytes.Equal(result.Plaintext, seed) {
		t.Fatalf("got %x, want %x", result.Plaintext, seed)
	}
}

// The apiserver rejects responses over its limits, and annotation keys that
// are not fully qualified domain names.
func TestEncryptFitsApiserverLimits(t *testing.T) {
	checkResponse := func(t *testing.T, resp *v2.EncryptResponse) {
		if len(resp.Ciphertext) > apiserverCiphertextMaxSize {
			t.Errorf("ciphertext is %d bytes, the apiserver allows %d", len(resp.Ciphertext), apiserverCiphertextMaxSize)
		}
		if len(resp.KeyId) > apiserverKeyIdMaxSize {
			t.Errorf("key ID is %d bytes, the apiserver allows %d", len(resp.KeyId), apiserverKeyIdMaxSize)
		}
		total := 0
		for key, value := range resp.Annotations {
			total += len(key) + len(value)
			if errs := validation.IsFullyQualifiedDomainName(field.NewPath("annotations"), key); len(errs) > 0 {
				t.Errorf("annotation key %q: %v", key, errs.ToAggregate())
			}
		}
		if total > apiserverAnnotationsMaxSize {
			t.Errorf("annotations are %d bytes, the apiserver allows %d", total, apiserverAnnotationsMaxSize)
		}
		if _, ok := resp.Annotations[recovery.Annotation]; !ok {
			t.Errorf("no %s annotation", recovery.Annotation)
		}
	}

	t.Run("normal mode", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := fakeCloudKMS(t)
		escrow := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, "some-suffix"), identity.Recipient())
		resp, err := escrow.Encrypt(t.Context(), &v2.EncryptRequest{
			Uid:       "encrypt",
			Plaintext: bytes.Repeat([]byte{0x42}, 32),
		})
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		checkResponse(t, resp)
	})

	t.Run("recovery mode", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		recoveryMode := newRecoveryPlugin(identity, identity.Recipient())
		resp, err := recoveryMode.Encrypt(t.Context(), &v2.EncryptRequest{
			Uid:       "encrypt",
			Plaintext: bytes.Repeat([]byte{0x42}, 32),
		})
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		checkResponse(t, resp)
	})
}

// The apiserver drops an Encrypt whose key ID is not the one Status reported.
func TestKeyId(t *testing.T) {
	t.Run("normal mode Status and Encrypt match", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := fakeCloudKMS(t)
		escrow := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, ""), identity.Recipient())

		// Upstream only learns the key version from a Cloud KMS response, so
		// the very first Status reports the key without a version.
		encrypted, err := escrow.Encrypt(t.Context(), &v2.EncryptRequest{
			Uid:       "encrypt",
			Plaintext: []byte("seed"),
		})
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		status, err := escrow.Status(t.Context(), &v2.StatusRequest{})
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		expected := testKeyVersion + ":rk-" + recovery.Fingerprint(identity.Recipient())
		if status.KeyId != expected {
			t.Errorf("Status key ID is %q, want %q", status.KeyId, expected)
		}
		if encrypted.KeyId != expected {
			t.Errorf("Encrypt key ID is %q, want %q", encrypted.KeyId, expected)
		}
	})

	t.Run("normal mode with a key suffix", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := fakeCloudKMS(t)
		escrow := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, "again"), identity.Recipient())
		encrypted, err := escrow.Encrypt(t.Context(), &v2.EncryptRequest{
			Uid:       "encrypt",
			Plaintext: []byte("seed"),
		})
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		expected := testKeyVersion + ":again:rk-" + recovery.Fingerprint(identity.Recipient())
		if encrypted.KeyId != expected {
			t.Errorf("Encrypt key ID is %q, want %q", encrypted.KeyId, expected)
		}
	})

	t.Run("changing the recipient changes the key ID", func(t *testing.T) {
		first, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		second, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := fakeCloudKMS(t)
		firstStatus, err := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, ""), first.Recipient()).Status(t.Context(), &v2.StatusRequest{})
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		secondStatus, err := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, ""), second.Recipient()).Status(t.Context(), &v2.StatusRequest{})
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if firstStatus.KeyId == secondStatus.KeyId {
			t.Fatalf("both recipients report key ID %q", firstStatus.KeyId)
		}
	})

	t.Run("recovery mode Status and Encrypt match", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		recoveryMode := newRecoveryPlugin(identity, identity.Recipient())
		status, err := recoveryMode.Status(t.Context(), &v2.StatusRequest{})
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		encrypted, err := recoveryMode.Encrypt(t.Context(), &v2.EncryptRequest{
			Uid:       "encrypt",
			Plaintext: []byte("seed"),
		})
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		expected := "recovery:rk-" + recovery.Fingerprint(identity.Recipient())
		if status.KeyId != expected {
			t.Errorf("Status key ID is %q, want %q", status.KeyId, expected)
		}
		if encrypted.KeyId != expected {
			t.Errorf("Encrypt key ID is %q, want %q", encrypted.KeyId, expected)
		}
		if status.Healthz != "ok" {
			t.Errorf("Status healthz is %q, want ok", status.Healthz)
		}
	})
}

func TestEscrowDecrypt(t *testing.T) {
	t.Run("suffixed key ID still decrypts with the right key", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		keys, calls := fakeCloudKMS(t)
		escrow := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, "again"), identity.Recipient())
		result, err := escrow.Decrypt(t.Context(), &v2.DecryptRequest{
			Uid:        "decrypt",
			Ciphertext: []byte("kms:seed"),
			KeyId:      testKeyVersion + ":again:rk-" + recovery.Fingerprint(identity.Recipient()),
			Annotations: map[string][]byte{
				recovery.Annotation: {1},
			},
		})
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if string(result.Plaintext) != "seed" {
			t.Fatalf("got %q, want seed", result.Plaintext)
		}
		expected := []string{"/v1/" + testKeyURI + ":decrypt"}
		if got := calls(); len(got) != 1 || got[0] != expected[0] {
			t.Fatalf("Cloud KMS calls %v, want %v", got, expected)
		}
	})

	t.Run("recovery only ciphertext", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		keys, calls := fakeCloudKMS(t)
		escrow := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, ""), identity.Recipient())
		_, err = escrow.Decrypt(t.Context(), &v2.DecryptRequest{
			Uid:        "decrypt",
			Ciphertext: recoveryOnlyCiphertext,
			KeyId:      "recovery:rk-" + recovery.Fingerprint(identity.Recipient()),
		})
		if !errors.Is(err, errRecoveryOnly) {
			t.Fatalf("got %v, want errRecoveryOnly", err)
		}
		if got := calls(); len(got) != 0 {
			t.Fatalf("Cloud KMS was called: %v", got)
		}
	})
}

// Objects written before the recovery key was configured have no recovery
// copy until they are rewritten, the counter is how you find them.
func TestUnprotectedDecrypts(t *testing.T) {
	t.Run("seed without a recovery copy", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := fakeCloudKMS(t)
		escrow := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, ""), identity.Recipient())
		before := unprotectedDecryptsCount(t, reasonNoRecoveryCopy)
		_, err = escrow.Decrypt(t.Context(), &v2.DecryptRequest{
			Uid:        "decrypt",
			Ciphertext: []byte("kms:seed"),
			KeyId:      testKeyVersion,
		})
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if result := unprotectedDecryptsCount(t, reasonNoRecoveryCopy) - before; result != 1 {
			t.Fatalf("counter went up by %v, want 1", result)
		}
	})

	t.Run("seed escrowed to a different recovery key", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		old, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := fakeCloudKMS(t)
		escrow := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, ""), identity.Recipient())
		beforeOther := unprotectedDecryptsCount(t, reasonOtherRecoveryKey)
		beforeNoCopy := unprotectedDecryptsCount(t, reasonNoRecoveryCopy)
		_, err = escrow.Decrypt(t.Context(), &v2.DecryptRequest{
			Uid:        "decrypt",
			Ciphertext: []byte("kms:seed"),
			KeyId:      testKeyVersion + ":rk-" + recovery.Fingerprint(old.Recipient()),
			Annotations: map[string][]byte{
				recovery.Annotation: {1},
			},
		})
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if result := unprotectedDecryptsCount(t, reasonOtherRecoveryKey) - beforeOther; result != 1 {
			t.Fatalf("other_recovery_key went up by %v, want 1", result)
		}
		if result := unprotectedDecryptsCount(t, reasonNoRecoveryCopy) - beforeNoCopy; result != 0 {
			t.Fatalf("no_recovery_copy went up by %v, want 0", result)
		}
	})

	t.Run("seed with a recovery copy", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := fakeCloudKMS(t)
		escrow := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, ""), identity.Recipient())
		beforeOther := unprotectedDecryptsCount(t, reasonOtherRecoveryKey)
		beforeNoCopy := unprotectedDecryptsCount(t, reasonNoRecoveryCopy)
		_, err = escrow.Decrypt(t.Context(), &v2.DecryptRequest{
			Uid:        "decrypt",
			Ciphertext: []byte("kms:seed"),
			KeyId:      testKeyVersion + ":rk-" + recovery.Fingerprint(identity.Recipient()),
			Annotations: map[string][]byte{
				recovery.Annotation: {1},
			},
		})
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if result := unprotectedDecryptsCount(t, reasonOtherRecoveryKey) - beforeOther; result != 0 {
			t.Fatalf("other_recovery_key went up by %v, want 0", result)
		}
		if result := unprotectedDecryptsCount(t, reasonNoRecoveryCopy) - beforeNoCopy; result != 0 {
			t.Fatalf("no_recovery_copy went up by %v, want 0", result)
		}
	})

	t.Run("upstream healthz decrypt", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		keys, _ := fakeCloudKMS(t)
		escrow := newEscrowPlugin(v2.NewPlugin(keys, testKeyURI, ""), identity.Recipient())
		beforeOther := unprotectedDecryptsCount(t, reasonOtherRecoveryKey)
		beforeNoCopy := unprotectedDecryptsCount(t, reasonNoRecoveryCopy)
		_, err = escrow.Decrypt(t.Context(), &v2.DecryptRequest{
			Uid:        "decrypt",
			Ciphertext: []byte("kms:secret"),
		})
		if err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
		if result := unprotectedDecryptsCount(t, reasonOtherRecoveryKey) - beforeOther; result != 0 {
			t.Fatalf("other_recovery_key went up by %v, want 0", result)
		}
		if result := unprotectedDecryptsCount(t, reasonNoRecoveryCopy) - beforeNoCopy; result != 0 {
			t.Fatalf("no_recovery_copy went up by %v, want 0", result)
		}
	})
}

func TestRecoveryDecrypt(t *testing.T) {
	t.Run("no recovery annotation", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		recoveryMode := newRecoveryPlugin(identity, identity.Recipient())
		_, err = recoveryMode.Decrypt(t.Context(), &v2.DecryptRequest{
			Uid:        "the-request",
			Ciphertext: []byte("kms:seed"),
			KeyId:      testKeyVersion,
		})
		if err == nil || !strings.Contains(err.Error(), "the-request") || !strings.Contains(err.Error(), "no recovery annotation") {
			t.Fatalf("got %v, want an error naming the request", err)
		}
	})

	t.Run("unknown annotation format", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		recoveryMode := newRecoveryPlugin(identity, identity.Recipient())
		_, err = recoveryMode.Decrypt(t.Context(), &v2.DecryptRequest{
			Uid:        "the-request",
			Ciphertext: []byte("kms:seed"),
			KeyId:      testKeyVersion,
			Annotations: map[string][]byte{
				recovery.Annotation: {9, 1, 2, 3},
			},
		})
		if err == nil || !strings.Contains(err.Error(), "unknown recovery annotation format 9") {
			t.Fatalf("got %v, want an error about format 9", err)
		}
	})

	t.Run("encrypted to a different recovery key", func(t *testing.T) {
		identity, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		other, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		wrapped, err := recovery.Wrap(other.Recipient(), []byte("seed"))
		if err != nil {
			t.Fatal(err)
		}
		recoveryMode := newRecoveryPlugin(identity, identity.Recipient())
		_, err = recoveryMode.Decrypt(t.Context(), &v2.DecryptRequest{
			Uid:        "the-request",
			Ciphertext: []byte("kms:seed"),
			KeyId:      testKeyVersion + ":rk-" + recovery.Fingerprint(other.Recipient()),
			Annotations: map[string][]byte{
				recovery.Annotation: wrapped,
			},
		})
		if err == nil || !strings.Contains(err.Error(), "different recovery key") || !strings.Contains(err.Error(), recovery.Fingerprint(identity.Recipient())) {
			t.Fatalf("got %v, want an error naming the loaded recovery key", err)
		}
	})
}
