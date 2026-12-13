# DELIBERATE CHECKOV FAILURE: proof for plan.md Done means 3. This PR must be
# closed, never merged. Not a stack: nothing applies or plans this folder.
#
# Remote desktop (3389) open to the whole internet: Checkov's CKV_AWS_25.

resource "aws_security_group" "checkov_proof" {
  name        = "checkov-proof"
  description = "Deliberately insecure: RDP from anywhere"

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
