variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "IR"
}

variable "alert_emails" {
  description = "Addresses subscribed to the alerts (each must confirm the subscription email, once per Region)."
  type        = list(string)
  default     = []
}

variable "enable_global_service_rules" {
  description = "Create the IAM/Organizations rule. Set true only in us-east-1 (us-gov-west-1, cn-north-1 in those partitions)."
  type        = bool
  default     = false
}

variable "enable_regional_rules" {
  description = "Create the regional tampering/root rule. Keep true in every Region you use."
  type        = bool
  default     = true
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = { "ir:managed-by" = "incident-response" }
}
