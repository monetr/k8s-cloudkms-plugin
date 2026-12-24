# Disaster recovery: reading the cluster without Cloud KMS

Every DEK seed the plugin encrypts with Cloud KMS is also encrypted to an offline [age](https://age-encryption.org)
post-quantum key, the **recovery key**. If Cloud KMS ever becomes unusable for good (a key version destroyed past its
restore window, the project deleted, the account suspended), the plugin can be started with the recovery key's private
half and kube-apiserver can read everything again, without Google.

The recovery key is an escape hatch that doesn't depend on Google, which also means none of Google's protections apply
to it. Read [What holding the recovery key means](#what-holding-the-recovery-key-means) before you generate one.

This doesn't cover the TPM or Workload Identity Federation side. Losing a host's TPM key is fixed by creating a new key
and uploading its JWKS (see the [README](../README.md)), and Cloud KMS keeps working the whole time.

## How it works

kube-apiserver with KMS v2 doesn't send your Secrets to the plugin. It generates a 32-byte **seed**, asks the plugin to
encrypt that once, and derives a per-object key from the seed for every write. Each object in etcd stores:

| Field | What it holds | Size limit in kube-apiserver |
| --- | --- | --- |
| `EncryptedData` | the object, AES-GCM, key derived from the seed | none here |
| `EncryptedDEKSource` | the seed, encrypted by Cloud KMS | 1 KB |
| `KeyID` | Cloud KMS key version, plus `:rk-<fingerprint>` | 1 KB |
| `Annotations` | **the seed encrypted to the recovery key** | 32 KB total |

The plugin's `Encrypt` returns the Cloud KMS ciphertext as usual and adds one annotation,
`age-recovery.k8s-cloudkms-plugin.monetr.app`, holding the seed encrypted to the recovery key (about 1.7 KB).
kube-apiserver copies the annotation into every object written with that seed and hands it back on every `Decrypt`. In
recovery mode the plugin decrypts the annotation with the recovery key and never calls Google.

That makes every encrypted object about 1.7 KB bigger in etcd, for every revision etcd keeps of it. Keep it in mind if
you have a lot of Secrets, like Helm release history.

### Why an annotation and not the ciphertext

KMS v2 annotations are meant for plugin data like this second copy of the seed:

- [KEP-3299](https://github.com/kubernetes/enhancements/blob/18a70e7449b40677daa0a50c7bd5dd29aea00855/keps/sig-auth/3299-kms-v2-improvements/README.md#proposal),
  the KMS v2 design, describes `annotations` as "structured data, can be used for debugging, recovery, opaque to API
  server, stored unencrypted". It lists "Recovery when KMS KEK is deleted" as a non-goal for Kubernetes itself, recovery
  is left to the plugin.
- The [`EncryptResponse` proto
  comment](https://github.com/kubernetes/enhancements/blob/18a70e7449b40677daa0a50c7bd5dd29aea00855/keps/sig-auth/3299-kms-v2-improvements/README.md#key_id-and-rotation)
  says annotations are "stored in plaintext in etcd. KMS plugin implementations are responsible for pre-encrypting any
  sensitive data". The seed is encrypted to the recovery key before it goes in. The same section says `DecryptRequest`
  gets back "the same key_id and annotations returned by the previous EncryptResponse".
- The limits come from
  [`envelope.go`](https://github.com/kubernetes/kubernetes/blob/241d4f5fce8a3432b66fea88ee385d4ebd540687/staging/src/k8s.io/apiserver/pkg/storage/value/encrypt/envelope/kmsv2/envelope.go):
  `encryptedDEKSourceMaxSize = 1 * 1024`, `annotationsMaxSize = 32 * 1024`, and `validateAnnotations` requires annotation
  keys to be domain names. The ciphertext field only ever holds a wrapped 32-byte key, so 1 KB is a sanity bound. A
  post-quantum age blob doesn't fit there, it fits in an annotation.

### The key ID

The plugin appends `:rk-<fingerprint>` to every key ID, where the fingerprint is the first 8 bytes of the SHA-256 of the
recipient, in hex. The key ID from `Status` is authoritative for kube-apiserver
([KEP-3299](https://github.com/kubernetes/enhancements/blob/18a70e7449b40677daa0a50c7bd5dd29aea00855/keps/sig-auth/3299-kms-v2-improvements/README.md#key_id-and-rotation)):
when it changes, kube-apiserver generates a new seed and marks objects written under the old one as stale. So changing
the recovery key works the same way as rotating the Cloud KMS key. Turning the feature on for the first time changes the
key ID too, which is what gets every apiserver onto an escrowed seed without a restart.

It also means a node with a different recovery key than the others shows up as a different key ID hash in
kube-apiserver's `apiserver_envelope_encryption_key_id_hash_*` metrics. The plugin uses the same suffix to tell which
recovery key an object was escrowed to, see [setup step 5](#5-check-nothing-was-missed).

### Recovery mode

Started with `--recovery-identity`, the plugin:

- never opens the TPM, never talks to STS or Cloud KMS, and ignores `--key-uri`, `--wif-provider` and `--jwt-issuer`.
- refuses to start unless the identity matches `--recovery-recipient-file`.
- decrypts from the annotation, and fails with the request's UID if an object has none.
- reports `Healthz: ok` and the key ID `recovery:rk-<fingerprint>`.
- answers `Encrypt` with a placeholder ciphertext plus the usual annotation. kube-apiserver calls `Encrypt` for every
  v2 provider whenever the key ID changes, not just the first one, and fails its `kms-providers` health check if that
  fails ([`rotateDEKOnKeyIDChange`](https://github.com/kubernetes/kubernetes/blob/241d4f5fce8a3432b66fea88ee385d4ebd540687/staging/src/k8s.io/apiserver/pkg/server/options/encryptionconfig/config.go)).
  Nothing should be written with it, because the runbook puts a different provider first. If something is, the recovery
  key can still read it, and the plugin in normal mode refuses it with an error saying so.
- doesn't serve the healthz socket. Its systemd watchdog only checks that the gRPC server answers.

## Setting it up

### 1. Generate the recovery key

On an offline machine, with age v1.4.0 or later (`age-keygen` makes post-quantum keys by default since v1.4.0; on
v1.3.x add `-pq`):

```sh
age --version
age-keygen -o recovery.age.key
age-keygen -y recovery.age.key > recovery.age.pub

head -c 8 recovery.age.pub                          # must print age1pq1.
grep -c '^AGE-SECRET-KEY-PQ-1' recovery.age.key     # must print 1
echo ok | age -R recovery.age.pub | age -d -i recovery.age.key
```

`recovery.age.pub` is public. It can go in git, Terraform, and on every node. `recovery.age.key` goes into escrow (see
[Escrow](#escrow)) and never touches a node outside of a recovery.

The plugin only accepts post-quantum keys. Snapshots of etcd can be kept for years, and [age v1.4.0 deprecated
X25519-only keys](https://github.com/FiloSottile/age/releases/tag/v1.4.0) because files encrypted to them "could become
retroactively decryptable in the future".

### 2. Configure Terraform

Put `recovery.age.pub` at `terraform/recovery.age.pub`, next to the `jwks/` directory, and apply. `plugin_args` now
includes `--recovery-recipient-file` for every host, and a new output gives the fingerprint:

```sh
terraform -chdir=terraform output -raw recovery_recipient_fingerprint
```

The file must contain only the `age1pq1...` line, which is what `age-keygen -y` writes.

### 3. Roll out to the control plane

The recovery key needs KMS v2 (`--kms=v2`, the default) and Kubernetes 1.29 or later. Check that none of your nodes set
`--kms=v1`:

```sh
grep -o -- '--kms=[^ ]*' /etc/k8s-cloudkms-plugin/env   # nothing, or --kms=v2
```

Then on each control-plane node, one at a time:

1. Install the new plugin binary, and the recipient on every node:

   ```sh
   install -D -m 0644 recovery.age.pub /etc/k8s-cloudkms-plugin/recovery.age.pub
   ```

2. Update `/etc/k8s-cloudkms-plugin/env` from `terraform output -json plugin_args`, and the unit from
   [`deploy/systemd/k8s-cloudkms-plugin.service`](../deploy/systemd/k8s-cloudkms-plugin.service) (it gained
   `$RECOVERY_ARGS`). Then `systemctl daemon-reload && systemctl restart k8s-cloudkms-plugin`.
3. Check the log has the same fingerprint as Terraform:

   ```sh
   journalctl -u k8s-cloudkms-plugin -b | grep 'Recovery key fingerprint'
   ```

kube-apiserver doesn't need a restart. It polls `Status` about once a minute, sees the new key ID, and generates a new
seed that has a recovery copy.

### 4. Rewrite what's already there

Objects written before the rollout only have a Cloud KMS copy. Wait at least 5 minutes after the last node.
kube-apiserver picks up the new key ID at its next `Status` poll, about once a minute, but if the `Encrypt` for the new
seed fails it keeps writing with the old seed for up to 3 minutes after its last good poll
(`kmsv2PluginWriteDEKSourceMaxTTL`). Then rewrite every resource type your `EncryptionConfiguration` encrypts:

```sh
kubectl get secrets -A -o json | kubectl replace -f -
# and the same for every other resource type in the config
```

### 5. Check nothing was missed

Restart one kube-apiserver. Filling its watch cache decrypts everything once, and every decrypt of a seed the configured
recovery key can't recover counts towards a metric on that node's plugin:

```sh
curl -s localhost:8082/metrics | grep k8s_cloudkms_plugin_recovery_unprotected_decrypts_total
```

Both lines should be 0. Anything else is an object the rewrite missed, and the plugin logs a warning with its key ID.

- `reason="no_recovery_copy"` is an object with no recovery copy at all.
- `reason="other_recovery_key"` is an object escrowed to a different recovery key. That's the old key after
  [changing it](#changing-the-recovery-key), or a node whose `recovery.age.pub` doesn't match the others.

### 6. Write down the date

etcd snapshots taken before step 4 finished don't have recovery copies. Only snapshots taken after it can be recovered
with the recovery key. Note the date with the escrow.

## Escrow

### What holding the recovery key means

The recovery key is a second way to read every Secret, and it skips everything that protects the first one. Reading
etcd through Cloud KMS needs a node's TPM, has to pass IAM and any [IP restriction](restricting-by-ip.md), leaves an
entry in Cloud Audit Logs, and can be revoked. The Cloud KMS key itself can't be exported.

The recovery key is a file. Anyone with a copy of it and a copy of etcd (a snapshot, a backup, the disk of an old node)
can read every Secret offline. Nothing logs it, and nothing can take it back for data they already copied. That makes
it the easiest key to steal in this whole setup, so:

- Keep it offline. It never goes on a networked machine, or into anything that syncs (password managers, cloud storage,
  git), except onto the one node during a recovery.
- [Split it](#splitting-the-key-between-people) so that no single person or location holds the whole key, and have
  someone else watch the generation.
- Every etcd snapshot and backup taken after setup is now only as safe as the recovery key. Keep their retention
  bounded, because changing the recovery key later doesn't help for backups that already exist.
- Once the key has been on a networked machine, treat it as burned and [change it](#changing-the-recovery-key).

### What to store

Each escrow location should hold:

- `recovery.age.key`, or one share of it if you [split it](#splitting-the-key-between-people), and the fingerprint
  written down;
- static copies of the plugin binary and of `age` v1.4.0 or later, pinned to versions you've tested, so recovery doesn't
  depend on what you can download that day;
- [`deploy/systemd/recovery.conf`](../deploy/systemd/recovery.conf) and a printed copy of this document.

### Splitting the key between people

If no single person should be able to read etcd on their own, split the key with Shamir's secret sharing so that any M of
N shares rebuild it. The plugin doesn't know about this: it only ever reads a complete `recovery.age.key`. The split and
the rebuild both happen by hand, offline, with [`ssss`](https://manpages.debian.org/trixie/ssss/ssss.1.en.html) (the
`ssss` package on Debian). The key is a single 77 character line, well under the 128 characters `ssss` can split.

When generating the key, on the same offline machine, for 2 of 3:

```sh
ssss-split -t 2 -n 3 -w recovery -q < recovery.age.key > shares
```

`shares` has one line per share, `recovery-1-...`, `recovery-2-...` and so on. Print each one, give each to a different
person or location, and then destroy both `shares` and `recovery.age.key`. Keep `recovery.age.pub`, it's public.

To rebuild it during a recovery, paste any 2 shares, one per line:

```sh
ssss-combine -t 2 -q 2> recovery.age.key
age-keygen -y recovery.age.key | cmp - recovery.age.pub && echo ok
```

`ssss-combine` writes the secret to stderr, not stdout, hence the `2>`.

This only protects the key while it's stored. Once rebuilt, the whole key is on one machine again, which is why the key
is treated as burned after a recovery. It also can't stop whoever generated the key from keeping a full copy, so have
someone else watch the generation.

## Recovering

When Cloud KMS can't be used, recover on **one** control-plane node. The recovery key only ever touches that node, and
nothing written during the recovery needs it afterwards.

1. **Stop every kube-apiserver, this node's too**, for example by moving their static pod manifests out of
   `/etc/kubernetes/manifests`. Restore an etcd snapshot first if this is a restore rather than an outage.

   This node's kube-apiserver has to stay stopped until step 5. If it runs while the plugin is in recovery mode and
   `kms` is still first in its config, it writes new objects that only the recovery key can read, and the plugin in
   normal mode refuses them.
2. **Pick a new primary provider.** In the moment that's a `secretbox` key, since it needs nothing external. Move to a
   new Cloud KMS key afterwards. Generate the key with `head -c 32 /dev/urandom | base64`.
3. **Rewrite the `EncryptionConfiguration`** (the file kube-apiserver's `--encryption-provider-config` points at) with
   the new provider first, then the existing `kms` provider unchanged, then `identity`:

   ```yaml
   apiVersion: apiserver.config.k8s.io/v1
   kind: EncryptionConfiguration
   resources:
     - resources:
         - secrets
       providers:
         - secretbox:
             keys:
               - name: recovery-2026-12-17
                 secret: <the base64 key from step 2>
         - kms:
             apiVersion: v2
             name: <same name as before>
             endpoint: unix:///var/run/kmsplugin/socket.sock
             timeout: 3s
         - identity: {}
   ```

   The `kms` provider must keep the same `name`, because every stored object starts with `k8s:enc:kms:v2:<name>:`.
4. **Load the recovery key** on the node. If it was split, [rebuild it](#splitting-the-key-between-people) first:

   ```sh
   install -m 0600 -D recovery.age.key /run/k8s-cloudkms-plugin/recovery.age.key
   install -D -m 0644 recovery.conf /etc/systemd/system/k8s-cloudkms-plugin.service.d/recovery.conf
   systemctl daemon-reload && systemctl restart k8s-cloudkms-plugin
   journalctl -u k8s-cloudkms-plugin -b | grep -E 'recovery mode|Recovery key fingerprint'
   ```

   The log should say it's running in recovery mode, with the fingerprint from the escrow. `/run` is tmpfs, so the key
   isn't written to disk. Leave the file in place until you're done, every restart of the plugin reads it again.
5. **Start this node's kube-apiserver**, by moving its manifest back.
6. **Check you can read everything:**

   ```sh
   kubectl get secrets -A -o json > /dev/null
   ```

7. **Rewrite every encrypted resource type**, the same as in [setup step 4](#4-rewrite-whats-already-there). They're now
   all encrypted with `secretbox`.
8. **Check nothing is left on the old provider.** This should print 0:

   ```sh
   etcdctl get --prefix /registry/ --print-value-only | grep -a -c 'k8s:enc:kms:v2:<name>:'
   ```

9. **Take the recovery key back off the node.** Remove the `kms` provider from the config and restart kube-apiserver.
   Then:

   ```sh
   rm /etc/systemd/system/k8s-cloudkms-plugin.service.d/recovery.conf
   rm /run/k8s-cloudkms-plugin/recovery.age.key
   systemctl daemon-reload && systemctl stop k8s-cloudkms-plugin
   ```

10. **Bring the other control-plane nodes back** with the same `EncryptionConfiguration`.
11. **Afterwards**, treat the recovery key as burned, since it sat on a live node. Generate a new one, set up a new
    Cloud KMS key, roll out the plugin with both, and migrate from `secretbox` to `kms` the usual way: `kms` first,
    `secretbox` second, rewrite everything, then remove `secretbox`.

If Cloud KMS comes back partway through, you can stop and go back to normal mode, but anything written since step 5 is
encrypted with `secretbox`. Keep the `secretbox` provider in the config, after `kms`, remove the drop-in, then rewrite
everything before you remove `secretbox`.

## Drills

Nothing in normal operation ever reads the recovery copy, so a bug that writes a bad one would only show up on the day
you need it. Test it quarterly, and after any change to the plugin's recovery code, on a throwaway machine:

1. Restore a recent production etcd snapshot (`etcdutl snapshot restore`) and run etcd and kube-apiserver against it,
   with the production `EncryptionConfiguration`.
2. Run the plugin with only `--recovery-recipient-file` and `--recovery-identity` (plus the socket path), using the key
   from escrow.
3. Read every resource type the production `EncryptionConfiguration` encrypts, like `kubectl get secrets -A -o json`.
   Each one must succeed, and the counts must match production.
4. Destroy the machine.

## Changing the recovery key

Generate a new key, replace `terraform/recovery.age.pub` and `/etc/k8s-cloudkms-plugin/recovery.age.pub` on every node,
and restart the plugins. The key ID changes, so kube-apiserver makes a new seed. Then do [setup steps 4 to
6](#4-rewrite-whats-already-there) again. In step 5, anything still escrowed to the old key shows up as
`reason="other_recovery_key"`.

Keep the old recovery key until every etcd snapshot taken before the rewrite has aged out of your backups. If the old
key leaked, the same steps contain it, but snapshots taken before the rewrite stay readable with it. Keeping backup
retention bounded is the only fix for those.
