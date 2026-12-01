# Clean IaC fixture: SSH reachable from one private range only.
resource "aws_security_group" "ssh" {
  name        = "clean-ssh"
  description = "Clean fixture: SSH from the office range only"

  ingress {
    description = "SSH from the private range"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
