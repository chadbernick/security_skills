output "resource_group_name" {
  value = local.resource_group_name
}

output "log_analytics_workspace_id" {
  value = azurerm_log_analytics_workspace.ir.id
}

output "log_analytics_workspace_customer_id" {
  description = "Workspace (customer) ID used by az monitor log-analytics query."
  value       = azurerm_log_analytics_workspace.ir.workspace_id
}

output "evidence_storage_account_id" {
  description = "Evidence storage account (Shared Key off, Entra ID only)."
  value       = azurerm_storage_account.evidence.id
}

output "log_archive_storage_account_id" {
  description = "Log-archive storage account that the diagnostic settings write to."
  value       = azurerm_storage_account.log_archive.id
}

output "evidence_container_id" {
  value = azurerm_storage_container.evidence.id
}

output "responder_group_object_id" {
  value = local.responder_object_id == "" ? null : local.responder_object_id
}
