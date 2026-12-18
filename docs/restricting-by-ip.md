# Restricting the plugin's identity to your network

The [README](../README.md) explains why the plugin's TPM key can't leave the
host. This document adds a second, independent control: Google Cloud only
accepts the plugin's requests if they come from your nodes' public IP
addresses. Then a credential that does leave the host is useless for Cloud
KMS anywhere else.

The control is [VPC Service Controls](https://docs.cloud.google.com/vpc-service-controls/docs/overview)
(VPC-SC). You put the project that holds the key ring inside a *service
perimeter* and allow the plugin's identities in only from an *access level*
that lists your egress IPs.

VPC-SC applies to **every** caller of the services it protects in that
project, not only the plugin. That includes you in the Cloud console, `gcloud`
on your laptop, and Terraform in CI. A perimeter can't be scoped to one
identity, so only the plugin is limited by IP here, and an ingress rule lets
your admin group in from anywhere. Admin access relies on your other controls,
such as MFA. Read [Avoiding lockout](#avoiding-lockout) before you enforce
anything.

## What this protects against, and what it doesn't

The private key can't be exported, so the realistic stolen credential is a
**bearer token**: the federated access token from STS, or the service
account's access token if you impersonate one. Either one is valid for up to an hour and could be read
from process memory, a core dump, or a debugging session. Today, whoever has
such a token can use Cloud KMS from anywhere until it expires. Inside a
perimeter, a KMS request with that token from any other IP is denied, whatever
IAM allows.

It does **not** protect against:

- **Anyone who can send traffic from your egress IPs.** The check is the source
  IP Google sees. If your nodes sit behind a NAT that other machines share,
  those machines pass the check too. They still need a valid token, and IAM
  still applies.
- **An attacker on the host itself.** They are already on the allowed network,
  and they can ask the TPM to sign. The PCR binding in the README and access
  control on `/dev/tpmrm0` are the defences there.
- **Stolen admin credentials.** Admins are deliberately not limited by IP, so
  a stolen admin session works from anywhere, within what IAM grants it.
- **Use of resources outside the perimeter.** The perimeter protects the
  projects inside it. The plugin's identities should have no roles anywhere
  else. In this repo's Terraform, each host's federated principal only has
  `roles/cloudkms.cryptoKeyEncrypterDecrypter` on one key.

Spoofing the source IP doesn't work. Google's APIs are reached over TLS on TCP,
so the attacker would also have to receive the responses at your address.

## Why VPC Service Controls, and not something simpler

Google has no IP condition that you can attach to this identity's KMS access:

- **IAM Conditions** can't see the client IP. The `request.auth.access_levels`
  attribute only works with Identity-Aware Proxy, not Cloud KMS
  ([attribute reference](https://docs.cloud.google.com/iam/docs/conditions-attribute-reference)).
- **Workload Identity Federation attribute conditions** only see the claims in
  the JWT, not the request's source
  ([WIF with other providers](https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-other-providers)).
- **Deny policies** can only condition on resource tags
  ([deny policies](https://docs.cloud.google.com/iam/docs/deny-overview)).
- **Context-Aware Access for service accounts** can bind an IP-based access
  level to a service account
  ([setup guide](https://docs.cloud.google.com/access-context-manager/docs/set-up-caa-service-accounts)).
  It only covers service accounts, though, not the federated `principal://`
  identity that the plugin uses by default. See
  [Alternative: Context-Aware Access for service accounts](#alternative-context-aware-access-for-service-accounts).

VPC-SC covers every API the plugin uses, for any kind of identity.

## Requirements

- **A Google Cloud organization.** Every perimeter lives in an access policy,
  and an access policy's parent is always `organizations/ORG_ID`
  ([AccessPolicy](https://docs.cloud.google.com/access-context-manager/docs/reference/rest/v1/accessPolicies)).
  A project with no organization can't use VPC-SC.
- **The org's access policy.** An organization has at most one org-level
  access policy. If yours doesn't have one yet, create it with
  `gcloud access-context-manager policies create --organization=ORG_ID --title=…`.
  You can also use a policy
  [scoped to just this project](https://docs.cloud.google.com/vpc-service-controls/docs/scoped-policies-overview).
  Scoped policies also require the org-level policy to exist.
- **`roles/accesscontextmanager.policyAdmin`** (or `policyEditor`) for whoever
  applies this. It can be granted only at the organization or on an individual
  access policy, not on a folder or project
  ([access control](https://docs.cloud.google.com/vpc-service-controls/docs/access-control)).
- **Static public egress IPs for every node.** IPv4, IPv6, or both. See
  [Node IP changes are an outage](#node-ip-changes-are-an-outage).
- **A dedicated project** for the workload identity pool and the key ring. See
  [Use a dedicated project](#use-a-dedicated-project).

## What gets restricted

The plugin calls two Google APIs by default, and a third if you run it with
`--impersonate-service-account`. All three
[support VPC-SC](https://docs.cloud.google.com/vpc-service-controls/docs/supported-products):

| API | Call | Identity Google sees |
| --- | --- | --- |
| `sts.googleapis.com` | Exchange the TPM-signed JWT for a federated token. | None. The token method has no authorization, so ingress rules for it must use `ANY_IDENTITY`. |
| `iamcredentials.googleapis.com` | `generateAccessToken` for the service account. Only with `--impersonate-service-account`. | The host's federated principal, `principal://…/subject/node-1`. |
| `cloudkms.googleapis.com` | Encrypt, decrypt, and `TestIamPermissions` from healthz and the systemd watchdog. | The host's federated principal, or the service account if you impersonate. |

Restricting STS is optional, because a token exchange is useless without Cloud
KMS. It is cheap to do, though, and it means even a valid JWT can't be
exchanged off-network. VPC-SC only restricts a token exchange whose audience
is a project-level resource
([STS limitations](https://docs.cloud.google.com/vpc-service-controls/docs/supported-products#sts)). The plugin's audience is the provider
(`//iam.googleapis.com/projects/NUM/locations/global/workloadIdentityPools/…`),
which is in a project, so the exchange should be restricted. Google doesn't
name workload identity pool providers explicitly, so
[confirm it in dry run](#3-exercise-every-path).

Don't add other services to the perimeter unless you mean to. Each one is
another set of admin workflows that stops working from outside your IPs.

## Terraform

These resources go alongside [`terraform/`](../terraform/), and refer to its
`google_iam_workload_identity_pool.plugin` and
`google_iam_workload_identity_pool_provider.host`. They are written for that
module's default, where each host uses its federated principal directly. If you
impersonate a service account, see
[below](#if-you-impersonate-a-service-account). They create the perimeter in **dry-run** mode. Nothing is blocked until you
[enforce it](#5-enforce).

```hcl
variable "access_policy_id" {
  description = "Numeric ID of the access policy (accessPolicies/<this>). `gcloud access-context-manager policies list --organization=ORG_ID`."
  type        = string
}

variable "node_egress_cidrs" {
  description = "Public IPv4/IPv6 CIDRs that every plugin host egresses from, as Google sees them. Public ranges only."
  type        = list(string)
}

variable "admin_group" {
  description = "Google group of humans who administer this project, e.g. kms-admins@example.com."
  type        = string
}

data "google_project" "this" {}

locals {
  # The same per-host principals that are granted the key in terraform/.
  host_principals = [
    for host in keys(google_iam_workload_identity_pool_provider.host) :
    "principal://iam.googleapis.com/${google_iam_workload_identity_pool.plugin.name}/subject/${host}"
  ]
}

# Where the plugin hosts are.
resource "google_access_context_manager_access_level" "nodes" {
  parent = "accessPolicies/${var.access_policy_id}"
  name   = "accessPolicies/${var.access_policy_id}/accessLevels/k8s_cloudkms_plugin_nodes"
  title  = "k8s_cloudkms_plugin_nodes"

  basic {
    conditions {
      ip_subnetworks = var.node_egress_cidrs
    }
  }
}

resource "google_access_context_manager_service_perimeter" "plugin" {
  parent         = "accessPolicies/${var.access_policy_id}"
  name           = "accessPolicies/${var.access_policy_id}/servicePerimeters/k8s_cloudkms_plugin"
  title          = "k8s_cloudkms_plugin"
  perimeter_type = "PERIMETER_TYPE_REGULAR"

  # Dry run: `spec` is evaluated and violations are logged, but nothing is
  # denied. To enforce, rename `spec` to `status` and set this to false.
  use_explicit_dry_run_spec = true

  spec {
    resources = ["projects/${data.google_project.this.number}"]
    restricted_services = [
      "cloudkms.googleapis.com",
      # Only used with --impersonate-service-account. Restricted anyway, so
      # that adding impersonation later can't skip the perimeter.
      "iamcredentials.googleapis.com",
      "sts.googleapis.com",
    ]

    # 1. STS token exchange, from the nodes. STS calls carry no identity, so
    #    this has to be ANY_IDENTITY. The JWT signature is still checked.
    ingress_policies {
      ingress_from {
        identity_type = "ANY_IDENTITY"
        sources {
          access_level = google_access_context_manager_access_level.nodes.name
        }
      }
      ingress_to {
        resources = ["*"]
        operations {
          service_name = "sts.googleapis.com"
          method_selectors {
            method = "*"
          }
        }
      }
    }

    # 2. Each host uses KMS, from the nodes.
    ingress_policies {
      ingress_from {
        identities = local.host_principals
        sources {
          access_level = google_access_context_manager_access_level.nodes.name
        }
      }
      ingress_to {
        resources = ["*"]
        operations {
          service_name = "cloudkms.googleapis.com"
          method_selectors {
            method = "*"
          }
        }
      }
    }

    # 3. Admins can do anything in the project, from any IP. Keep this to
    #    named identities: ANY_IDENTITY here would also let a stolen plugin
    #    token in from anywhere. See "Avoiding lockout".
    ingress_policies {
      ingress_from {
        identities = ["group:${var.admin_group}"]
        sources {
          access_level = "*"
        }
      }
      ingress_to {
        resources = ["*"]
        operations {
          service_name = "*"
        }
      }
    }
  }
}
```

Notes:

- **The plugin's identity is never allowed from anywhere else.** Rule 2 names
  only the hosts' principals, and only from `node_egress_cidrs`. The admin rule
  allows any source, but names only the admin group. A request must match one
  rule on *both* identity and source.
- **Rules are additive.** A request is allowed if any one ingress rule matches
  it ([ingress and egress rules](https://docs.cloud.google.com/vpc-service-controls/docs/ingress-egress-rules)).
- **Rule 2 lists each host, like the grants on the key.** A host removed from
  `var.hosts` leaves the rule too. Any listed host may use any node IP. To pin
  each host to its own address, write one rule per host with a per-host access
  level. That trades a lot more configuration for a little more isolation.
  Ingress rules have accepted WIF `principal://` and
  `principalSet://` identities since February 2025
  ([supported identities](https://docs.cloud.google.com/vpc-service-controls/docs/supported-identities),
  [release notes](https://docs.cloud.google.com/vpc-service-controls/docs/release-notes)).
- **Access levels can't name federated identities.** An access level's
  `members` field only takes `user:` and `serviceAccount:`, not groups or WIF
  principals. That's why identities go in the ingress rules, and access levels
  only hold IPs
  ([access level attributes](https://docs.cloud.google.com/access-context-manager/docs/access-level-attributes)).
- **Only public ranges.** IP-based access levels match the public address
  Google sees, after any NAT. Private ranges (`10.0.0.0/8` and so on) don't
  work here
  ([access level design](https://docs.cloud.google.com/vpc-service-controls/docs/access-level-design)).
  An access level attribute holds at most 200 entries, and that limit can't be
  raised ([quotas](https://docs.cloud.google.com/access-context-manager/quotas)).

### If you impersonate a service account

With `--impersonate-service-account`, each host's principal calls IAM
Credentials, and the KMS call is made as the service account. Create the
service account as the
[README describes](../README.md#alternative-impersonating-a-service-account),
then make two changes to the perimeter:

- In rule 2, set `identities = [google_service_account.plugin.member]`, using
  your own service account resource.
- Add this rule, which lets the hosts mint service account tokens from the
  nodes:

  ```hcl
  ingress_policies {
    ingress_from {
      identities = local.host_principals
      sources {
        access_level = google_access_context_manager_access_level.nodes.name
      }
    }
    ingress_to {
      resources = ["*"]
      operations {
        service_name = "iamcredentials.googleapis.com"
        method_selectors {
          method = "*"
        }
      }
    }
  }
  ```

## Avoiding lockout

A perimeter applies to the whole project, and to every identity, for the
services it restricts. With the configuration above enforced, these all fail
for any identity that no ingress rule names, unless you plan for them:

- **The Cloud console.** Google treats the console as outside every perimeter,
  so KMS, IAM Credentials and STS pages for the project stop working for anyone
  no rule lets in ([known limitations](https://docs.cloud.google.com/vpc-service-controls/docs/supported-products#console)).
- **Cloud Shell.** Google treats it as outside every perimeter too, so don't
  count on it as a way back in.
- **`gcloud kms …`**.
- **Anything that impersonates a service account before calling KMS.** The
  KMS call carries the service account's token, so it is checked as that
  service account, not as you. Your admin group's rule doesn't cover it. If the
  plugin impersonates a service account, that is what you want for that one: it
  is only allowed from the nodes, even when an admin impersonates it. For any
  other service account, give it its own rule.
- **Terraform.** `plan` refreshes the key ring, the crypto key and its IAM
  bindings through `cloudkms.googleapis.com`, so it fails too.
- **The cluster itself**, if a node's egress IP changes.

### Use a dedicated project

The perimeter's blast radius is everything in the project that uses a
restricted service. Put the pool and the key ring (and the service account, if
you impersonate one) in a project of their own, with nothing else in it. Then
restricting KMS, IAM Credentials and STS affects only this plugin and the
people who administer it.

[`terraform/`](../terraform/) deploys the pool and the key ring into
`var.project_id`. Point that at a dedicated project, not a shared one.

### Let admins in from anywhere

Ingress rule 3 lets members of `admin_group` do anything in the project, from
any IP. A source of `access_level = "*"` allows any network origin
([ingress rules](https://docs.cloud.google.com/vpc-service-controls/docs/ingress-egress-rules)).
Admin access then depends on what protects that group, such as MFA, so keep it
small.

Ingress rules accept `group:` identities, so admin access follows group
membership. You don't need to edit the perimeter when people join or leave.

Never add the plugin's identities to this rule, and never use `ANY_IDENTITY`
with this source. Rules are additive, so either one would let a stolen plugin
token in from anywhere.

### Allow your Terraform runner

The identity that runs `terraform apply` needs an ingress rule too. A member of
the admin group is already covered. For a service account, you have two options:

- **Give it a rule limited to a fixed egress.** Use a self-hosted runner, or one
  with a static IP, and add that IP to an access level. This is better, because
  a service account has no MFA.
- **Add it to rule 3's `identities`.** Do this for hosted CI with unpredictable
  IPs. A stolen CI credential then works from anywhere, but that credential can
  already rewrite the perimeter.

### Keep a way back in that the perimeter can't block

Perimeters are edited through the Access Context Manager API,
`accesscontextmanager.googleapis.com`. That API isn't a VPC-SC
[supported product](https://docs.cloud.google.com/vpc-service-controls/docs/supported-products),
so no perimeter can restrict it. Anyone with `policyAdmin` on the access policy
can still fix the perimeter from any IP, even when every other request to the
project is denied. That's your break-glass path. Keep it working:

- **Grant `roles/accesscontextmanager.policyAdmin` on the organization (or on
  the access policy) to a small break-glass group.** Manage that grant outside
  the Terraform that manages the perimeter, so a bad apply can't remove it.
- **Remove an identity from the perimeter before you delete it.** If the
  perimeter names a deleted group or service account (for example after
  re-creating a service account that a rule names), listing and updating perimeters
  with `gcloud`, the console or Terraform fails with "The email address is
  invalid or non-existent". Only the REST API, with
  `deletedPrincipalSyntax=DELETED_PRINCIPAL_SYNTAX_SUPPORT_ENABLED`, still
  works
  ([deleted principals](https://docs.cloud.google.com/vpc-service-controls/docs/supported-identities)).
- **Mind Context-Aware Access bindings for admins.** If your organization binds
  access levels to users (`gcpUserAccessBindings`), those apply to every
  Google Cloud API, including Access Context Manager. Then the break-glass path
  is limited by IP too.
- **Write down the recovery commands**, and practise them while the perimeter
  is still in dry run. Access level changes have no dry-run mode: they take
  effect immediately. In order of preference:

  ```sh
  # Find the policy and perimeter.
  gcloud access-context-manager policies list --organization=ORG_ID
  gcloud access-context-manager perimeters list --policy=POLICY_ID

  # Put the nodes' new egress IP in their access level. This replaces the
  # level's conditions, so list every CIDR it should keep.
  cat > /tmp/nodes.yaml <<'EOF'
  - ipSubnetworks:
    - 203.0.113.0/24
    - 198.51.100.7/32
  EOF
  gcloud access-context-manager levels update k8s_cloudkms_plugin_nodes \
    --policy=POLICY_ID --basic-level-spec=/tmp/nodes.yaml

  # Last resort: remove the perimeter. Every protection in this document is
  # gone until you re-apply it.
  gcloud access-context-manager perimeters delete k8s_cloudkms_plugin --policy=POLICY_ID
  ```

- **Then make the same change in Terraform.** The next `apply` resets the
  nodes level to `var.node_egress_cidrs`, and re-creates a deleted perimeter.
- **Expect propagation delay.** Google says perimeter changes can take up to
  30 minutes to take effect, and requests may be denied in the meantime
  ([managing perimeters](https://docs.cloud.google.com/vpc-service-controls/docs/manage-service-perimeters#update)).
  Wait that long before you conclude a fix didn't work.

### Node IP changes are an outage

If a node's egress IP leaves `node_egress_cidrs`, every token exchange and KMS
call from it is denied straight away. A cached access token doesn't help,
because the source IP is checked on each request. That node's kube-apiserver
is left with the data encryption keys it has already cached: it can't read
Secrets encrypted under any other key, and it soon can't write Secrets either.

The plugin stays up, and the systemd watchdog doesn't restart it, because a
denial isn't a hang. It logs a `Cloud KMS access check` warning to the journal
within about a minute. A restart fails straight away, because the plugin
fetches a token at startup, so don't restart it to try to fix this.

- **Add a new node's IPs to `node_egress_cidrs` before you bring it up.**
  Remove a node's IPs after you revoke it.
- **Include IPv6 if the node has it.** If the node has a global IPv6 address,
  it will probably reach `*.googleapis.com` over IPv6. Google then sees the
  IPv6 address, not your IPv4 NAT. List both, or disable IPv6 egress for these
  hosts.
- **Alert on denials.** See [Monitoring](#monitoring). A denial for the
  plugin's identity means either a misconfiguration or someone using a
  stolen token.

## Rolling it out

### 1. Find your egress IPs

On each node, check which addresses Google sees. Do this over both IPv4 and
IPv6:

```sh
curl -4 -s https://ifconfig.me; echo
curl -6 -s https://ifconfig.me; echo
```

Put the results in `node_egress_cidrs`.

- **IPv4:** use the `/32`, or the enclosing range you own.
- **IPv6:** use the stable prefix, usually the `/64` or the prefix your ISP
  delegates. Not the `/128` that `curl` prints, which is often a temporary
  privacy address that rotates within hours or days.
- **These are only a starting point.** `ifconfig.me` shows the address *it*
  sees, which isn't always the address Google sees. Proxies, or NAT and routing
  that depend on the destination, can change it. The authoritative value is
  `requestMetadata.callerIp` in the dry-run logs in step 4.

### 2. Apply in dry run

Apply the Terraform above as written, with `use_explicit_dry_run_spec = true`
and the configuration in `spec`. In
[dry-run mode](https://docs.cloud.google.com/vpc-service-controls/docs/dry-run-mode),
Google evaluates the perimeter and logs what it *would* deny, but denies
nothing.

### 3. Exercise every path

While the perimeter is in dry run, do everything that will have to keep
working:

- Restart the plugin on each node, and run its healthz with `?ping-kms=true`
  (see the README's *Checking health*).
- Leave it running for longer than an hour, so at least one token refresh
  happens.
- Run `terraform plan` from wherever it normally runs.
- As a member of `admin_group`, on a network that isn't in
  `node_egress_cidrs`, open the key ring in the console and run a `gcloud kms`
  command. Neither should log a violation. Check the console in particular,
  because Google treats it as outside every perimeter.
- Make a request from outside, to confirm it *would* be denied. For example,
  run `gcloud kms keys list` against the key ring as an identity that isn't in
  `admin_group`.
- Confirm that token exchanges are restricted. On one node, run
  `systemctl edit k8s-cloudkms-plugin`, add
  `Environment=HTTPS_PROXY=http://PROXY:3128` under `[Service]` for a proxy
  outside `node_egress_cidrs`, and restart the plugin. Check for a dry-run
  violation from `sts.googleapis.com` with the proxy's address as `callerIp`,
  then remove the override. Its KMS calls will show up as violations too. If
  there is no STS violation, token exchanges aren't restricted. Cloud KMS is
  still protected, but a stolen JWT can be exchanged off-network.

### 4. Check the logs

VPC-SC writes violations to the project's `cloudaudit.googleapis.com/policy`
log ([audit logging](https://docs.cloud.google.com/vpc-service-controls/docs/audit-logging)).
Dry-run violations have `metadata.dryRun` set:

```sh
gcloud logging read --project=PROJECT_ID --freshness=1d '
  log_id("cloudaudit.googleapis.com/policy")
  protoPayload.metadata."@type"="type.googleapis.com/google.cloud.audit.VpcServiceControlAuditMetadata"
  protoPayload.metadata.dryRun=true
'
```

Each entry names the caller (`authenticationInfo`, and
`requestMetadata.callerIp`), the service and method, and a `violationReason`.
For example, `NO_MATCHING_ACCESS_LEVEL` means no ingress rule matched both
the caller's identity and its source IP. It doesn't say which of the two was
wrong.

Also use these entries to check which identity each call is evaluated as.
Rule 2 assumes the KMS call is checked as the host's `principal://`. With
impersonation, Google doesn't document this explicitly: the rules assume the
`generateAccessToken` call is checked as the host's `principal://`, and the
KMS call as the service account. The
[violation analyzer](https://docs.cloud.google.com/vpc-service-controls/docs/violation-analyzer)
in the console explains a single denial, from its unique ID.

The only dry-run violations you should see are the ones you made on purpose
in step 3. Anything else is a request that will start failing on enforcement.
Fix the rules and check again.

### 5. Enforce

Do this in a quiet window. It can take up to 30 minutes to take effect, and
requests may be wrongly denied while it does.

In the perimeter resource, rename `spec { … }` to `status { … }`, set
`use_explicit_dry_run_spec = false`, and apply. Don't restart any plugin until
the change has propagated and healthz with `?ping-kms=true` passes on every
node. Then repeat step 3 for real: restart the plugin on one node first, and
check its healthz before the others.

For later changes, you can set `use_explicit_dry_run_spec = true` and add a
`spec` block next to `status`. Dry-run the new configuration while the old one
keeps being enforced, then copy it into `status`.

## Monitoring

Once it's enforced, any violation in the policy log (with no `dryRun`) is a
denied request. Alert on all of them:

```
log_id("cloudaudit.googleapis.com/policy")
protoPayload.metadata."@type"="type.googleapis.com/google.cloud.audit.VpcServiceControlAuditMetadata"
NOT protoPayload.metadata.dryRun=true
```

The plugin's watchdog calls Cloud KMS about once a minute, so a blocked node
logs around 60 violations an hour. Set the alert's time between notifications
high enough that one blocked node doesn't page you repeatedly.

Then look at `protoPayload.requestMetadata.callerIp` and the identity:

- **The plugin's identities denied from an IP outside `node_egress_cidrs`.**
  Either a node's egress IP changed, or someone is using a stolen token. Check
  the node's current egress IP before you act. If it isn't a node, revoke the
  host as described in the README, and work out how the token leaked.
- **The plugin's identities denied from a node's IP.** The rules don't match
  the identity. For example, the host isn't in `var.hosts`, or rule 2 names a
  service account but the host isn't impersonating (or the reverse).
- **STS denials** have no identity. Find them with
  `protoPayload.serviceName="sts.googleapis.com"`.

To split by source in the filter, add a clause like
`NOT ip_in_net(protoPayload.requestMetadata.callerIp, "203.0.113.0/24")` for
each node range
([query language](https://docs.cloud.google.com/logging/docs/view/logging-query-language)).

Turn the filter into a
[log-based alert](https://docs.cloud.google.com/logging/docs/alerting/log-based-alerts).

## Alternative: Context-Aware Access for service accounts

[Context-Aware Access for service accounts](https://docs.cloud.google.com/access-context-manager/docs/set-up-caa-service-accounts)
binds an access level directly to a service account, or to every service
account in a project (`gcloud access-context-manager cloud-bindings create --service-account=…`).
Then that service account's requests must satisfy the access level, which can
include IP subnetworks.

It doesn't affect anyone else, so lockout isn't a concern. It only applies if
you use `--impersonate-service-account`, though. By default the plugin has no
service account, so there is nothing to bind. Even with impersonation, it is a
weaker fit:

- **It only covers service accounts.** The federated principal that calls IAM
  Credentials isn't covered, and neither is the STS exchange.
- **Google's page doesn't say** whether it applies to tokens minted by
  impersonation, which is the only way the plugin acts as the service account.
  Test that in its dry-run mode before you rely on it.

If you use it, use it alongside the perimeter, not instead of it.
