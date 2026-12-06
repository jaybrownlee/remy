variable "name" {
  description = "Name prefix for every resource."
  type        = string
  default     = "remy"
}

variable "subnet_id" {
  description = "Private subnet for the instance. It needs outbound HTTPS (NAT gateway, or VPC endpoints for SSM plus a route to ghcr.io)."
  type        = string
}

variable "image" {
  description = "Remy container image. Pin a version tag or digest."
  type        = string
  default     = "ghcr.io/jaybrownlee/remy:1.0.0"
}

variable "instance_type" {
  description = "EC2 instance type. Must match var.architecture."
  type        = string
  default     = "t4g.small"
}

variable "architecture" {
  description = "CPU architecture of the Amazon Linux 2023 AMI: arm64 or x86_64."
  type        = string
  default     = "arm64"

  validation {
    condition     = contains(["arm64", "x86_64"], var.architecture)
    error_message = "architecture must be arm64 or x86_64."
  }
}

variable "data_volume_size_gb" {
  description = "Size of the encrypted EBS volume that holds the SQLite database and local mailbox."
  type        = number
  default     = 20
}

variable "kms_key_arn" {
  description = "Customer-managed KMS key for EBS encryption. Null uses the AWS-managed aws/ebs key."
  type        = string
  default     = null
}

variable "snapshot_retention_days" {
  description = "Daily data-volume snapshots to keep. Set 0 to disable the snapshot policy."
  type        = number
  default     = 14
}

variable "tags" {
  description = "Tags applied to every resource."
  type        = map(string)
  default     = {}
}
