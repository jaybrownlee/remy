output "instance_id" {
  description = "EC2 instance running the Remy workspace."
  value       = aws_instance.workspace.id
}

output "data_volume_id" {
  description = "Encrypted EBS volume that holds the database and local mailbox."
  value       = aws_ebs_volume.data.id
}

output "port_forward_command" {
  description = "Run locally, then open http://127.0.0.1:8000."
  value       = "aws ssm start-session --target ${aws_instance.workspace.id} --document-name AWS-StartPortForwardingSession --parameters portNumber=8000,localPortNumber=8000"
}

output "shell_command" {
  description = "Open an operator shell on the instance (then use remy-admin)."
  value       = "aws ssm start-session --target ${aws_instance.workspace.id}"
}
