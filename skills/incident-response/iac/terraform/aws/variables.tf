variable "name_prefix" {
  description = "Prefix for IR resource names."
  type        = string
  default     = "IR"
}

variable "evidence_bucket_name" {
  description = "Globally unique name for the evidence bucket. Prefer a dedicated security or forensics account."
  type        = string
}

variable "evidence_lock_mode" {
  description = "Object Lock default mode. GOVERNANCE lets a privileged IR admin shorten retention; COMPLIANCE nobody can."
  type        = string
  default     = "GOVERNANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.evidence_lock_mode)
    error_message = "evidence_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "evidence_retention_days" {
  description = "Default retention for evidence objects. Legal holds can extend individual objects."
  type        = number
  default     = 365
}

variable "evidence_admin_principal_arns" {
  description = "Extra principals (ARN patterns) allowed to delete evidence or change the bucket policy. Keep minimal."
  type        = list(string)
  default     = []
}

variable "ir_trusted_principal_arns" {
  description = "Principals allowed to assume the IR roles (with MFA): your IR team's role or account root ARNs."
  type        = list(string)
}

variable "isolation_vpc_ids" {
  description = "VPCs that get a pre-built isolation security group."
  type        = list(string)
  default     = []
}

variable "alert_emails" {
  description = "Addresses subscribed to tampering/root/persistence alerts (confirm the subscription email)."
  type        = list(string)
  default     = []
}

variable "enable_global_service_rules" {
  description = "Create the IAM/Organizations alert rule here. IAM events reach EventBridge only in us-east-1: keep true when this module is applied in us-east-1, set false elsewhere."
  type        = bool
  default     = true
}

variable "contain_user_names" {
  description = "CONTAINMENT: IAM users to attach IR-DenyAll to. Empty in normal operation."
  type        = list(string)
  default     = []
}

variable "contain_role_names" {
  description = "CONTAINMENT: IAM roles to attach IR-DenyAll to. Empty in normal operation."
  type        = list(string)
  default     = []
}

variable "revoke_role_sessions_before" {
  description = "CONTAINMENT: map of role name => ISO 8601 UTC time; sessions issued before it are denied. Writes an inline policy as the pipeline identity."
  type        = map(string)
  default     = {}
}

variable "blocked_cidrs" {
  description = "CONTAINMENT: CIDRs for the WAF block IP set (e.g. 203.0.113.9/32)."
  type        = list(string)
  default     = []
}

variable "waf_scope" {
  description = "REGIONAL (ALB, API Gateway) or CLOUDFRONT (must be applied in us-east-1)."
  type        = string
  default     = "REGIONAL"
}

variable "tags" {
  description = "Extra tags for every resource."
  type        = map(string)
  default     = {}
}
