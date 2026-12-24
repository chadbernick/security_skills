variable "subscription_id" {
  description = "Subscription that holds the IR resources and whose Activity Log is exported."
  type        = string
}

variable "name_prefix" {
  description = "Prefix for resource names (lowercase letters and digits keep it valid everywhere)."
  type        = string
  default     = "ir"
}

variable "location" {
  description = "Azure region for the resource group, workspace and storage accounts."
  type        = string
}

variable "create_resource_group" {
  description = "Create resource_group_name. Set false to use an existing resource group of that name."
  type        = bool
  default     = true
}

variable "resource_group_name" {
  description = "Resource group for IR resources. Prefer a dedicated security subscription, not a workload one."
  type        = string
  default     = "rg-incident-response"
}

variable "log_retention_days" {
  description = "Log Analytics interactive retention. Beyond the free period (31 days; 90 with Sentinel) retention is billed per GB per month."
  type        = number
  default     = 365
  validation {
    condition     = var.log_retention_days >= 30 && var.log_retention_days <= 730
    error_message = "log_retention_days must be between 30 and 730."
  }
}

variable "evidence_storage_account_name" {
  description = "Globally unique name for the evidence storage account (3-24 lowercase letters and digits). Holds responder-uploaded evidence only. Shared Key is always off on it, so only Entra ID identities can read or write. Must differ from log_archive_storage_account_name."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.evidence_storage_account_name))
    error_message = "evidence_storage_account_name must be 3-24 lowercase letters and digits."
  }
}

variable "log_archive_storage_account_name" {
  description = "Globally unique name for the log-archive storage account that the Entra ID, Activity Log and Key Vault diagnostic settings write to (3-24 lowercase letters and digits). Must differ from evidence_storage_account_name."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9]{3,24}$", var.log_archive_storage_account_name))
    error_message = "log_archive_storage_account_name must be 3-24 lowercase letters and digits."
  }
}

variable "storage_replication_type" {
  description = "Replication for both storage accounts: LRS, ZRS, GRS, RAGRS, GZRS or RAGZRS. Geo-redundant keeps a copy if the primary region is lost."
  type        = string
  default     = "GRS"
}

variable "log_archive_shared_access_key_enabled" {
  description = "Allow Shared Key (storage account key) access on the log-archive account only. On by default because Azure Monitor diagnostic settings that archive to a storage account can fail or drop logs when Shared Key is disabled. Turn it off only after confirming in a sandbox that diagnostic delivery still works with it off (new blobs keep appearing in every insights-* container). The container immutability policies apply either way. The evidence account always has Shared Key off."
  type        = bool
  default     = true
}

variable "soft_delete_days" {
  description = "Blob and container soft-delete retention on both storage accounts (1-365)."
  type        = number
  default     = 30
  validation {
    condition     = var.soft_delete_days >= 1 && var.soft_delete_days <= 365
    error_message = "soft_delete_days must be between 1 and 365."
  }
}

variable "immutability_days" {
  description = "Time-based retention on the evidence container (evidence account) and the insights-* containers (log-archive account): blobs can't be changed or deleted for this many days after they are written."
  type        = number
  default     = 365
}

variable "lock_immutability_policy" {
  description = "Lock the container immutability policies. Unlocked (default) protects blobs but an admin can shorten or delete the policy, like S3 GOVERNANCE. Locked can only be extended, never shortened or removed, like S3 COMPLIANCE. Irreversible: decide with counsel."
  type        = bool
  default     = false
}

variable "export_entra_logs" {
  description = "Create the tenant-wide Entra ID diagnostic setting. Requires Global Administrator or Security Administrator in the tenant."
  type        = bool
  default     = true
}

variable "entra_log_categories" {
  description = "Entra ID log categories to export. AuditLogs works on every tenant; sign-in, provisioning and Graph activity logs need Entra ID P1 or P2; RiskyUsers, UserRiskEvents and ServicePrincipalRiskEvents need P2. Remove what the tenant isn't licensed for if the apply fails."
  type        = list(string)
  default = [
    "AuditLogs",
    "SignInLogs",
    "NonInteractiveUserSignInLogs",
    "ServicePrincipalSignInLogs",
    "ManagedIdentitySignInLogs",
    "ProvisioningLogs",
    "RiskyUsers",
    "UserRiskEvents",
    "ServicePrincipalRiskEvents",
    "MicrosoftGraphActivityLogs",
  ]
}

variable "key_vault_ids" {
  description = "Resource IDs of Key Vaults whose AuditEvent logs are exported. Empty: none."
  type        = list(string)
  default     = []
}

variable "responder_group_name" {
  description = "Create a role-assignable Entra security group with this display name for responders. Empty: don't create one. Creating role-assignable groups needs Privileged Role Administrator or Global Administrator."
  type        = string
  default     = ""
}

variable "responder_group_object_id" {
  description = "Object ID of an existing Entra group to use for responders instead of creating one. It must be role-assignable for the directory roles to apply."
  type        = string
  default     = ""
}

variable "tags" {
  description = "Extra tags for every resource."
  type        = map(string)
  default     = {}
}
