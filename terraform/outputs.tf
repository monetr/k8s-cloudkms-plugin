# The age recovery recipient lives next to the JWKS files, at recovery.age.pub
# in this directory. See docs/disaster-recovery.md.
locals {
  recovery_recipient = trimspace(file("${path.module}/recovery.age.pub"))
}

output "key_uri" {
  description = "Value for --key-uri."
  value       = google_kms_crypto_key.secrets.id
}

# Ready-to-use plugin flags for each host, including its boot-state policy.
output "plugin_args" {
  value = {
    for host, provider in google_iam_workload_identity_pool_provider.host : host => join(" ", compact([
      "--key-uri=${google_kms_crypto_key.secrets.id}",
      "--wif-provider=${provider.name}",
      "--jwt-issuer=${var.jwt_issuer}",
      "--jwt-subject=${host}",
      var.tpm_key_pcrs == "" ? "" : "--tpm-key-pcrs=${var.tpm_key_pcrs}",
      var.tpm_pcr_public_key == "" ? "" : "--tpm-pcr-public-key=${var.tpm_pcr_public_key}",
      "--recovery-recipient-file=${var.recovery_recipient_host_path}",
    ]))
  }

  precondition {
    condition     = can(regex("^age1pq1[0-9a-z]+$", local.recovery_recipient))
    error_message = "recovery.age.pub must contain only one age post-quantum recipient (age1pq1...), the output of `age-keygen -y`."
  }
}

# Every host's plugin logs this at startup ("Recovery key fingerprint ..."),
# check that they match it. Same as recovery.Fingerprint in the plugin.
output "recovery_recipient_fingerprint" {
  value = substr(sha256(local.recovery_recipient), 0, 16)
}
