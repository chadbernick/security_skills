# incident-response readiness for one Azure subscription and its Entra ID tenant, as code.
#
# Deploy BEFORE an incident through your normal pipeline, ideally into a dedicated security subscription.
# Entra ID keeps sign-in logs for 7 days on the Free tier and 30 days on P1/P2, and Microsoft Graph activity logs,
# Key Vault logs and storage logs aren't collected at all until a diagnostic setting exists. This module creates
# those settings so the evidence is there when you need it.
#
# Creates:
#   - a resource group (or uses an existing one)
#   - a Log Analytics workspace with configurable retention (az-* hunting queries run here)
#   - an evidence storage account for responder uploads: versioning, soft delete, no public blobs, TLS 1.2,
#     Shared Key off (Entra ID only), and time-based immutability on the evidence container
#   - a separate log-archive storage account that the diagnostic settings write to: the same protections and
#     immutability on every insights-* container, with Shared Key on by default (see
#     log_archive_shared_access_key_enabled)
#   - an Entra ID (tenant) diagnostic setting exporting sign-in, audit, provisioning, risk and Graph activity logs
#   - a subscription Activity Log diagnostic setting
#   - optional Key Vault AuditEvent diagnostic settings
#   - an optional responder group with read-only Azure and Entra roles, ready for an outside IR firm
#
# Containment of Entra users, service principals and Azure resources is not here: Terraform can't reversibly
# disable a principal it doesn't manage. Use the plan's az-* CLI steps for that.

terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = { source = "hashicorp/azurerm", version = "~> 4.0" }
    azuread = { source = "hashicorp/azuread", version = "~> 3.0" }
  }
}

provider "azurerm" {
  features {}
  subscription_id = var.subscription_id
  # Shared Key is disabled on the evidence account (and may be on the log-archive account), so data-plane calls
  # must use Entra ID.
  storage_use_azuread = true
}

provider "azuread" {}

data "azurerm_subscription" "current" {}

locals {
  tags = merge({ "ir:managed-by" = "incident-response" }, var.tags)

  resource_group_name = var.create_resource_group ? azurerm_resource_group.ir[0].name : data.azurerm_resource_group.ir[0].name

  # Azure Monitor writes each category to a container named insights-logs-<category> (insights-activity-logs for the
  # Activity Log). Creating them here lets the immutability policy apply from the first blob.
  archive_containers = toset(concat(
    ["insights-activity-logs"],
    var.export_entra_logs ? [for c in var.entra_log_categories : "insights-logs-${lower(c)}"] : [],
    length(var.key_vault_ids) > 0 ? ["insights-logs-auditevent"] : [],
  ))

  activity_log_categories = ["Administrative", "Security", "Policy", "Alert", "Recommendation", "ServiceHealth",
  "ResourceHealth", "Autoscale"]

  create_responder_group = var.responder_group_name != "" && var.responder_group_object_id == ""
  responder_object_id = (var.responder_group_object_id != "" ? var.responder_group_object_id :
  (local.create_responder_group ? azuread_group.responders[0].object_id : ""))
  responders_enabled = var.responder_group_name != "" || var.responder_group_object_id != ""
}

# ------------------------------------------------------------------ resource group

resource "azurerm_resource_group" "ir" {
  count    = var.create_resource_group ? 1 : 0
  name     = var.resource_group_name
  location = var.location
  tags     = local.tags
}

data "azurerm_resource_group" "ir" {
  count = var.create_resource_group ? 0 : 1
  name  = var.resource_group_name
}

# ------------------------------------------------------------------ Log Analytics

# Cost: ingestion is billed per GB, and retention beyond the free period (31 days, or 90 with Sentinel) is billed
# per GB per month. Entra sign-in logs from a busy tenant can be several GB a day; size log_retention_days to need.
resource "azurerm_log_analytics_workspace" "ir" {
  name                = "${var.name_prefix}-law"
  location            = var.location
  resource_group_name = local.resource_group_name
  sku                 = "PerGB2018"
  retention_in_days   = var.log_retention_days
  tags                = local.tags
}

# ------------------------------------------------------------------ evidence storage

# Responder-uploaded evidence only. Shared Key is always off: only Entra ID identities can read or write, so account
# keys can't be used to tamper with evidence. Nothing in Azure Monitor writes here.
resource "azurerm_storage_account" "evidence" {
  name                              = var.evidence_storage_account_name
  location                          = var.location
  resource_group_name               = local.resource_group_name
  account_kind                      = "StorageV2"
  account_tier                      = "Standard"
  account_replication_type          = var.storage_replication_type
  min_tls_version                   = "TLS1_2"
  https_traffic_only_enabled        = true
  allow_nested_items_to_be_public   = false
  shared_access_key_enabled         = false
  default_to_oauth_authentication   = true
  infrastructure_encryption_enabled = true
  tags                              = local.tags

  blob_properties {
    versioning_enabled = true
    delete_retention_policy {
      days = var.soft_delete_days
    }
    container_delete_retention_policy {
      days = var.soft_delete_days
    }
  }
}

# Evidence collected by responders (disk images, exports, memory captures). Grant collectors
# "Storage Blob Data Contributor" on this container; with Shared Key off, nobody gets in through account keys.
resource "azurerm_storage_container" "evidence" {
  name                  = "evidence"
  storage_account_id    = azurerm_storage_account.evidence.id
  container_access_type = "private"
}

resource "azurerm_storage_container_immutability_policy" "evidence" {
  storage_container_resource_manager_id = azurerm_storage_container.evidence.id
  immutability_period_in_days           = var.immutability_days
  locked                                = var.lock_immutability_policy
  protected_append_writes_enabled       = false
}

# ------------------------------------------------------------------ log-archive storage

# Long-term archive that every diagnostic setting below writes to. Kept apart from the evidence account because
# Azure Monitor archive delivery can fail or drop logs when Shared Key is disabled on the destination account, so
# Shared Key stays on here by default (log_archive_shared_access_key_enabled). The container immutability policies
# still stop anyone, key holders included, from changing or deleting archived logs during the retention period.
resource "azurerm_storage_account" "log_archive" {
  name                              = var.log_archive_storage_account_name
  location                          = var.location
  resource_group_name               = local.resource_group_name
  account_kind                      = "StorageV2"
  account_tier                      = "Standard"
  account_replication_type          = var.storage_replication_type
  min_tls_version                   = "TLS1_2"
  https_traffic_only_enabled        = true
  allow_nested_items_to_be_public   = false
  shared_access_key_enabled         = var.log_archive_shared_access_key_enabled
  default_to_oauth_authentication   = true
  infrastructure_encryption_enabled = true
  tags                              = local.tags

  lifecycle {
    precondition {
      condition     = var.log_archive_storage_account_name != var.evidence_storage_account_name
      error_message = "log_archive_storage_account_name must differ from evidence_storage_account_name."
    }
  }

  blob_properties {
    versioning_enabled = true
    delete_retention_policy {
      days = var.soft_delete_days
    }
    container_delete_retention_policy {
      days = var.soft_delete_days
    }
  }
}

resource "azurerm_storage_container" "archive" {
  for_each              = local.archive_containers
  name                  = each.value
  storage_account_id    = azurerm_storage_account.log_archive.id
  container_access_type = "private"
}

# Azure Monitor appends to hourly blobs, so log containers allow protected append writes: new blocks can be added,
# existing data can't be changed or deleted.
resource "azurerm_storage_container_immutability_policy" "archive" {
  for_each                              = azurerm_storage_container.archive
  storage_container_resource_manager_id = each.value.id
  immutability_period_in_days           = var.immutability_days
  locked                                = var.lock_immutability_policy
  protected_append_writes_enabled       = true
}

# ------------------------------------------------------------------ Entra ID (tenant) logs

# Tenant-wide. Creating it needs Global Administrator or Security Administrator. AuditLogs works on every tenant;
# sign-in, provisioning and Graph activity categories need Entra ID P1 or P2, and the risk categories need P2.
resource "azurerm_monitor_aad_diagnostic_setting" "entra" {
  count                      = var.export_entra_logs ? 1 : 0
  name                       = "${var.name_prefix}-entra-logs"
  log_analytics_workspace_id = azurerm_log_analytics_workspace.ir.id
  storage_account_id         = azurerm_storage_account.log_archive.id

  dynamic "enabled_log" {
    for_each = toset(var.entra_log_categories)
    content {
      category = enabled_log.value
    }
  }

  depends_on = [azurerm_storage_container_immutability_policy.archive]
}

# ------------------------------------------------------------------ subscription Activity Log

# The Activity Log is kept 90 days by Azure; this keeps it as long as the workspace and log archive do.
resource "azurerm_monitor_diagnostic_setting" "activity_log" {
  name                       = "${var.name_prefix}-activity-log"
  target_resource_id         = data.azurerm_subscription.current.id
  log_analytics_workspace_id = azurerm_log_analytics_workspace.ir.id
  storage_account_id         = azurerm_storage_account.log_archive.id

  dynamic "enabled_log" {
    for_each = toset(local.activity_log_categories)
    content {
      category = enabled_log.value
    }
  }

  depends_on = [azurerm_storage_container_immutability_policy.archive]
}

# ------------------------------------------------------------------ Key Vault audit logs (optional)

# Key Vault data-plane access (secret, key and certificate reads) is not logged anywhere until this exists.
resource "azurerm_monitor_diagnostic_setting" "key_vault" {
  for_each                   = toset(var.key_vault_ids)
  name                       = "${var.name_prefix}-kv-audit"
  target_resource_id         = each.value
  log_analytics_workspace_id = azurerm_log_analytics_workspace.ir.id
  storage_account_id         = azurerm_storage_account.log_archive.id

  enabled_log {
    category = "AuditEvent"
  }

  depends_on = [azurerm_storage_container_immutability_policy.archive]
}

# ------------------------------------------------------------------ responder group (optional)

# A pre-staged, read-only group for your responders or an outside IR firm (MSP). On the day, adding their accounts
# to the group is the only change needed. Directory roles can only be assigned to role-assignable groups, which
# must be created that way (it can't be changed later).
resource "azuread_group" "responders" {
  count              = local.create_responder_group ? 1 : 0
  display_name       = var.responder_group_name
  description        = "Incident responders: read-only Azure and Entra access. Managed by incident-response IaC."
  security_enabled   = true
  mail_enabled       = false
  assignable_to_role = true
}

resource "azurerm_role_assignment" "responders" {
  for_each             = local.responders_enabled ? toset(["Reader", "Security Reader"]) : toset([])
  scope                = data.azurerm_subscription.current.id
  role_definition_name = each.value
  principal_id         = local.responder_object_id
  principal_type       = "Group"
}

resource "azuread_directory_role" "responders" {
  for_each     = local.responders_enabled ? toset(["Security Reader", "Global Reader"]) : toset([])
  display_name = each.value
}

resource "azuread_directory_role_assignment" "responders" {
  for_each            = azuread_directory_role.responders
  role_id             = each.value.template_id
  principal_object_id = local.responder_object_id
}
