# Planted IaC fixture: insecure on purpose (SSH open to the internet).
resource "aws_security_group" "ssh" {
  name        = "planted-ssh"
  description = "Planted fixture: SSH open to the world"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
