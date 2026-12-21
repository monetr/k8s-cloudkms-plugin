package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"filippo.io/age"
	"github.com/GoogleCloudPlatform/k8s-cloudkms-plugin/plugin"
	v2 "github.com/GoogleCloudPlatform/k8s-cloudkms-plugin/plugin/v2"
	"github.com/golang/glog"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"

	"github.com/monetr/k8s-cloudkms-plugin/recovery"
)

// recoveryOnlyCiphertext is what recovery mode returns from Encrypt in place of
// a Cloud KMS ciphertext. Only the recovery identity can read objects written
// with it.
var recoveryOnlyCiphertext = []byte("k8s-cloudkms-plugin/recovery-only/v1")

var errRecoveryOnly = errors.New("this object was written in recovery mode and can only be read with the recovery identity (--recovery-identity)")

// unprotectedDecrypts counts decrypts of seeds that the configured recovery
// key can't recover. Either the seed has no recovery copy, because the object
// was written before the recovery key was configured, or it was escrowed to a
// different recovery key, like the old one after changing it. Both need the
// object to be rewritten.
var unprotectedDecrypts = prometheus.NewCounterVec(
	prometheus.CounterOpts{
		Name: "k8s_cloudkms_plugin_recovery_unprotected_decrypts_total",
		Help: "Decrypt calls for a DEK seed the configured recovery key can't recover. Objects that use it can't be recovered without Cloud KMS.",
	},
	[]string{"reason"},
)

const (
	reasonNoRecoveryCopy   = "no_recovery_copy"
	reasonOtherRecoveryKey = "other_recovery_key"
)

func init() {
	prometheus.MustRegister(unprotectedDecrypts)
	// Create both up front so they show up as 0 in the metrics.
	unprotectedDecrypts.WithLabelValues(reasonNoRecoveryCopy)
	unprotectedDecrypts.WithLabelValues(reasonOtherRecoveryKey)
}

// recoveryKeyIdSuffix is appended to every key ID the plugin reports.
//
// The recipient's fingerprint is part of the key ID so that changing the
// recovery key changes the key ID. The apiserver then makes a new seed and
// marks old objects stale, the same as a Cloud KMS key rotation. Status and
// Encrypt must return the same key ID or the apiserver drops the response.
// https://github.com/kubernetes/enhancements/blob/18a70e7449b40677daa0a50c7bd5dd29aea00855/keps/sig-auth/3299-kms-v2-improvements/README.md#key_id-and-rotation
func recoveryKeyIdSuffix(recipient *age.HybridRecipient) string {
	return ":rk-" + recovery.Fingerprint(recipient)
}

// escrowPlugin is upstream's v2 plugin, but every seed it encrypts with Cloud
// KMS is also encrypted to the age recovery recipient.
type escrowPlugin struct {
	inner       *v2.Plugin
	recipient   *age.HybridRecipient
	keyIdSuffix string

	// Key IDs we already warned about missing recovery annotations for.
	warned sync.Map
}

var (
	_ plugin.Plugin                 = (*escrowPlugin)(nil)
	_ v2.KeyManagementServiceServer = (*escrowPlugin)(nil)
)

func newEscrowPlugin(inner *v2.Plugin, recipient *age.HybridRecipient) *escrowPlugin {
	return &escrowPlugin{
		inner:       inner,
		recipient:   recipient,
		keyIdSuffix: recoveryKeyIdSuffix(recipient),
	}
}

func (p *escrowPlugin) Register(s *grpc.Server) {
	v2.RegisterKeyManagementServiceServer(s, p)
}

func (p *escrowPlugin) Status(
	ctx context.Context,
	request *v2.StatusRequest,
) (*v2.StatusResponse, error) {
	resp, err := p.inner.Status(ctx, request)
	if err != nil {
		return nil, err
	}
	resp.KeyId += p.keyIdSuffix
	return resp, nil
}

func (p *escrowPlugin) Encrypt(
	ctx context.Context,
	request *v2.EncryptRequest,
) (*v2.EncryptResponse, error) {
	// If we can't make the recovery copy then fail the whole encrypt. The
	// apiserver should never get a seed that only Cloud KMS can read.
	wrapped, err := recovery.Wrap(p.recipient, request.Plaintext)
	if err != nil {
		return nil, err
	}
	resp, err := p.inner.Encrypt(ctx, request)
	if err != nil {
		return nil, err
	}
	resp.KeyId += p.keyIdSuffix
	// The age copy goes in an annotation, not the ciphertext. The apiserver caps
	// the ciphertext at 1 KB and a post-quantum age blob is about 1.7 KB, while
	// annotations get 32 KB (encryptedDEKSourceMaxSize and annotationsMaxSize).
	// https://github.com/kubernetes/kubernetes/blob/241d4f5fce8a3432b66fea88ee385d4ebd540687/staging/src/k8s.io/apiserver/pkg/storage/value/encrypt/envelope/kmsv2/envelope.go
	if resp.Annotations == nil {
		resp.Annotations = map[string][]byte{}
	}
	resp.Annotations[recovery.Annotation] = wrapped
	return resp, nil
}

func (p *escrowPlugin) Decrypt(
	ctx context.Context,
	request *v2.DecryptRequest,
) (*v2.DecryptResponse, error) {
	if bytes.Equal(request.Ciphertext, recoveryOnlyCiphertext) {
		return nil, errRecoveryOnly
	}
	// Upstream's healthz calls Decrypt without a key ID or annotations, only
	// count real requests from the apiserver.
	if request.KeyId != "" {
		reason := ""
		if _, ok := request.Annotations[recovery.Annotation]; !ok {
			reason = reasonNoRecoveryCopy
		} else if !strings.HasSuffix(request.KeyId, p.keyIdSuffix) {
			// The key ID ends in the fingerprint of the recovery key the seed was
			// escrowed to, see recoveryKeyIdSuffix.
			reason = reasonOtherRecoveryKey
		}
		if reason != "" {
			unprotectedDecrypts.WithLabelValues(reason).Inc()
			if _, warned := p.warned.LoadOrStore(request.KeyId, true); !warned {
				glog.Warningf("Decrypting a seed the configured recovery key can't recover (%s, key ID %q). Objects written with it can't be recovered without Cloud KMS until they are rewritten.", reason, request.KeyId)
			}
		}
	}
	return p.inner.Decrypt(ctx, request)
}

// recoveryPlugin serves the apiserver using only the age recovery identity. It
// never talks to Google.
type recoveryPlugin struct {
	identity    *age.HybridIdentity
	recipient   *age.HybridRecipient
	keyId       string
	keyIdSuffix string
}

var (
	_ plugin.Plugin                 = (*recoveryPlugin)(nil)
	_ v2.KeyManagementServiceServer = (*recoveryPlugin)(nil)
)

func newRecoveryPlugin(
	identity *age.HybridIdentity,
	recipient *age.HybridRecipient,
) *recoveryPlugin {
	return &recoveryPlugin{
		identity:    identity,
		recipient:   recipient,
		keyId:       "recovery" + recoveryKeyIdSuffix(recipient),
		keyIdSuffix: recoveryKeyIdSuffix(recipient),
	}
}

func (p *recoveryPlugin) Register(s *grpc.Server) {
	v2.RegisterKeyManagementServiceServer(s, p)
}

func (p *recoveryPlugin) Status(
	ctx context.Context,
	request *v2.StatusRequest,
) (*v2.StatusResponse, error) {
	return &v2.StatusResponse{
		// Same version upstream reports. The apiserver refuses a plugin whose
		// version changes while it is running.
		Version: "v2beta1",
		Healthz: "ok",
		KeyId:   p.keyId,
	}, nil
}

// Encrypt never protects new data in recovery mode, but it still has to work.
// The apiserver calls Encrypt for every v2 provider whenever the key ID
// changes, not just the first one, and fails its kms-providers health check if
// that fails (rotateDEKOnKeyIDChange).
// https://github.com/kubernetes/kubernetes/blob/241d4f5fce8a3432b66fea88ee385d4ebd540687/staging/src/k8s.io/apiserver/pkg/server/options/encryptionconfig/config.go
//
// If this provider is ever first in the config by mistake, what gets written
// can still be read with the recovery identity.
func (p *recoveryPlugin) Encrypt(
	ctx context.Context,
	request *v2.EncryptRequest,
) (*v2.EncryptResponse, error) {
	wrapped, err := recovery.Wrap(p.recipient, request.Plaintext)
	if err != nil {
		return nil, err
	}
	return &v2.EncryptResponse{
		Ciphertext: recoveryOnlyCiphertext,
		KeyId:      p.keyId,
		Annotations: map[string][]byte{
			recovery.Annotation: wrapped,
		},
	}, nil
}

func (p *recoveryPlugin) Decrypt(
	ctx context.Context,
	request *v2.DecryptRequest,
) (*v2.DecryptResponse, error) {
	wrapped, ok := request.Annotations[recovery.Annotation]
	if !ok {
		return nil, fmt.Errorf("request %s has no recovery annotation, it was written before the recovery key was configured", request.Uid)
	}
	seed, err := recovery.Unwrap(p.identity, wrapped)
	if err != nil {
		if !strings.HasSuffix(request.KeyId, p.keyIdSuffix) {
			return nil, fmt.Errorf("request %s was escrowed to a different recovery key (key ID %q), the loaded one is %s: %w", request.Uid, request.KeyId, recovery.Fingerprint(p.recipient), err)
		}
		return nil, fmt.Errorf("request %s: %w", request.Uid, err)
	}
	return &v2.DecryptResponse{
		Plaintext: seed,
	}, nil
}
