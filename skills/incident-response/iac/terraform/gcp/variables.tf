variable "name_prefix" {
  type    = string
  default = "IR"
}

variable "org_id" {
  description = "Numeric organization ID."
  type        = string
}

variable "security_project_id" {
  description = "Project that holds IR tooling and the evidence bucket (not a workload project)."
  type        = string
}

variable "evidence_bucket_name" {
  type = string
}

variable "location" {
  type    = string
  default = "US"
}

variable "evidence_retention_days" {
  type    = number
  default = 400
}

variable "lock_retention" {
  description = "Permanently lock the retention policy. Irreversible: decide deliberately."
  type        = bool
  default     = false
}

variable "responder_members" {
  description = "Members (group:ir@example.com) who may read evidence."
  type        = list(string)
  default     = []
}

variable "quarantine_networks" {
  description = "VPC networks that get quarantine firewall rules: projects/PROJECT/global/networks/NAME or the full self-link (https://www.googleapis.com/compute/v1/projects/...)."
  type        = list(string)
  default     = []
  validation {
    condition = alltrue([for n in var.quarantine_networks :
    can(regex("^(https://(www|compute)\\.googleapis\\.com/compute/(v1|beta)/)?projects/[^/]+/global/networks/[a-z]([-a-z0-9]{0,61}[a-z0-9])?$", n))])
    error_message = "Each quarantine_networks entry must be projects/PROJECT/global/networks/NAME or a full network self-link."
  }
}

variable "responder_group" {
  description = "Optional Google group email (ir-responders@example.com) granted org-level read-only investigation roles. Empty: no bindings."
  type        = string
  default     = ""
  validation {
    condition     = var.responder_group == "" || can(regex("^[^@\\s:]+@[^@\\s]+\\.[^@\\s]+$", var.responder_group))
    error_message = "responder_group must be a bare group email (no \"group:\" prefix) or empty."
  }
}

variable "contain_project_id" {
  description = "CONTAINMENT: project the deny policy attaches to. Required when contain_service_accounts is non-empty."
  type        = string
  default     = ""
}

variable "contain_service_accounts" {
  description = "CONTAINMENT: service account emails to deny. Empty in normal operation."
  type        = list(string)
  default     = []
}

variable "contain_denied_permissions" {
  description = "CONTAINMENT: permissions in v2 format; check Google's list of permissions deny policies support."
  type        = list(string)
  default = [
    "iam.googleapis.com/serviceAccountKeys.create",
    "iam.googleapis.com/serviceAccounts.getAccessToken",
    "secretmanager.googleapis.com/versions.access",
    "storage.googleapis.com/objects.get",
    "compute.googleapis.com/instances.create",
  ]
}

variable "labels" {
  type    = map(string)
  default = {}
}
