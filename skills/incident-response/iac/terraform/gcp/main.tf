# incident-response readiness for a Google Cloud organization, as code.
#
# Deploy BEFORE an incident through your normal pipeline, from a dedicated security project. Containment inputs
# default to empty; each incident change is a reviewed PR, a plan the incident commander reads, and an apply.
#
# Creates:
#   - an evidence bucket with uniform access, public access prevention, versioning and a retention policy
#     (lock it once you are sure of the period: a locked retention policy cannot be shortened or removed)
#   - an org-level log sink exporting Cloud Audit Logs and VPC flow logs to that bucket (gcp-preserve-logs)
#   - priority-0 quarantine firewall rules per listed network, matching the ir-quarantine tag (gcp-isolate-vm)
#   - optional: org-level read-only roles for a pre-staged responder group (responder_group)
#   - optional containment: an IAM deny policy on named service accounts (gcp-deny-policy)

terraform {
  required_version = ">= 1.5"
  required_providers {
    google = { source = "hashicorp/google", version = ">= 5.20" }
  }
}

locals {
  labels = merge({ "ir-managed-by" = "incident-response" }, var.labels)

  # quarantine_networks accepts full self-links or projects/P/global/networks/N. Each entry is normalized to the
  # short form (deduplicated), and the project and network name are taken from it with a regex, so parsing matches
  # the validation in variables.tf.
  network_pattern = "projects/(?P<project>[^/]+)/global/networks/(?P<name>[^/]+)$"
  quarantine_networks = {
    for short in distinct([for n in var.quarantine_networks :
      format("projects/%s/global/networks/%s", regex(local.network_pattern, n).project, regex(local.network_pattern, n).name)
    ]) : short => regex(local.network_pattern, short)
  }

  responder_roles = [
    "roles/logging.viewer",
    "roles/logging.privateLogViewer",
    "roles/iam.securityReviewer",
    "roles/securitycenter.findingsViewer",
    "roles/cloudasset.viewer",
    "roles/browser",
  ]
}

resource "google_storage_bucket" "evidence" {
  name                        = var.evidence_bucket_name
  project                     = var.security_project_id
  location                    = var.location
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false
  labels                      = local.labels

  versioning {
    enabled = true
  }

  retention_policy {
    retention_period = var.evidence_retention_days * 86400
    is_locked        = var.lock_retention
  }
}

resource "google_logging_organization_sink" "ir_audit" {
  name             = "${var.name_prefix}-audit-export"
  org_id           = var.org_id
  destination      = "storage.googleapis.com/${google_storage_bucket.evidence.name}"
  include_children = true
  filter           = "logName:\"cloudaudit.googleapis.com\" OR logName:\"compute.googleapis.com%2Fvpc_flows\""
}

resource "google_storage_bucket_iam_member" "sink_writer" {
  bucket = google_storage_bucket.evidence.name
  role   = "roles/storage.objectCreator"
  member = google_logging_organization_sink.ir_audit.writer_identity
}

resource "google_storage_bucket_iam_member" "responders_read" {
  for_each = toset(var.responder_members)
  bucket   = google_storage_bucket.evidence.name
  role     = "roles/storage.objectViewer"
  member   = each.value
}

# Pre-staged responder group: read-only access to logs (including Data Access logs), IAM policy, findings and
# asset inventory across the organization, so an outside responder can start the moment they are added to it.
resource "google_organization_iam_member" "responder_group" {
  for_each = var.responder_group == "" ? toset([]) : toset(local.responder_roles)
  org_id   = var.org_id
  role     = each.value
  member   = "group:${var.responder_group}"
}

# Quarantine: add the network tag "ir-quarantine" to a VM to cut it off. Allow the forensics host first if needed.
# Rule names carry a short hash of the network so two networks in one project don't collide.
resource "google_compute_firewall" "quarantine_ingress" {
  for_each      = local.quarantine_networks
  name          = "${lower(var.name_prefix)}-quarantine-deny-in-${substr(sha1(each.key), 0, 8)}"
  description   = "IR quarantine for ${each.value.name}: deny all ingress to VMs tagged ir-quarantine"
  project       = each.value.project
  network       = each.key
  priority      = 0
  direction     = "INGRESS"
  target_tags   = ["ir-quarantine"]
  source_ranges = ["0.0.0.0/0"]
  deny {
    protocol = "all"
  }
  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

resource "google_compute_firewall" "quarantine_egress" {
  for_each           = local.quarantine_networks
  name               = "${lower(var.name_prefix)}-quarantine-deny-out-${substr(sha1(each.key), 0, 8)}"
  description        = "IR quarantine for ${each.value.name}: deny all egress from VMs tagged ir-quarantine"
  project            = each.value.project
  network            = each.key
  priority           = 0
  direction          = "EGRESS"
  target_tags        = ["ir-quarantine"]
  destination_ranges = ["0.0.0.0/0"]
  deny {
    protocol = "all"
  }
  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# Containment as code: deny the listed service accounts the listed permissions on the project.
resource "google_iam_deny_policy" "contain_service_accounts" {
  count        = length(var.contain_service_accounts) > 0 ? 1 : 0
  parent       = urlencode("cloudresourcemanager.googleapis.com/projects/${var.contain_project_id}")
  name         = "${lower(var.name_prefix)}-contain-sa"
  display_name = "IR: deny compromised service accounts"
  rules {
    description = "Block compromised service accounts while the incident is investigated"
    deny_rule {
      denied_principals  = [for sa in var.contain_service_accounts : "principal://iam.googleapis.com/projects/-/serviceAccounts/${sa}"]
      denied_permissions = var.contain_denied_permissions
    }
  }
  lifecycle {
    precondition {
      condition     = var.contain_project_id != ""
      error_message = "contain_project_id must be set when contain_service_accounts is non-empty."
    }
  }
}
