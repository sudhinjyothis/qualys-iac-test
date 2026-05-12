# ============================================================
# QUALYS SECURITY TESTING — PASS & FAIL SCENARIOS
# Contains both secure (PASS) and misconfigured (FAIL)
# resources so Qualys can validate detection on both sides.
# WARNING: For IaC scanning/CSPM testing ONLY.
#          DO NOT apply to a real AWS account.
# ============================================================

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# ============================================================
# NETWORKING — VPC, Subnets, IGW (shared foundation)
# ============================================================

resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name        = "qualys-test-vpc"
    Environment = "security-test"
  }
}

# Public subnet (used by misconfigured resources)
resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "us-east-1a"
  map_public_ip_on_launch = false

  tags = {
    Name        = "qualys-test-public-subnet"
    Environment = "security-test"
  }
}

# Private subnet (used by secure resources)
resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.main.id
  cidr_block              = "10.0.2.0/24"
  availability_zone       = "us-east-1b"
  map_public_ip_on_launch = false

  tags = {
    Name        = "qualys-test-private-subnet"
    Environment = "security-test"
  }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.main.id

  tags = {
    Name        = "qualys-test-igw"
    Environment = "security-test"
  }
}


# ============================================================
# KMS — Secure key (shared for encrypting PASS resources)
# ============================================================

# [PASS] KMS key with rotation enabled
resource "aws_kms_key" "secure" {
  description             = "Qualys test — secure KMS key with rotation"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  tags = {
    Name        = "qualys-test-secure-key"
    Environment = "security-test"
  }
}

resource "aws_kms_alias" "secure" {
  name          = "alias/qualys-test-secure"
  target_key_id = aws_kms_key.secure.key_id
}

# [FAIL] KMS key with no rotation
resource "aws_kms_key" "insecure" {
  description         = "Qualys test — insecure KMS key, no rotation"
  enable_key_rotation = false  # MISCONFIG: Rotation disabled

  tags = {
    Name        = "qualys-test-insecure-key"
    Environment = "security-test"
  }
}


# ============================================================
# S3 — PASS (secure) vs FAIL (public + unencrypted)
# Qualys QIDs: CID 1810, 1811, 1812, 1834
# ============================================================

# [PASS] Secure private S3 bucket
resource "aws_s3_bucket" "secure" {
  bucket        = "qualys-test-secure-private-bucket"
  force_destroy = true

  tags = {
    Name        = "qualys-test-secure-s3"
    Environment = "security-test"
  }
}

resource "aws_s3_bucket_public_access_block" "secure" {
  bucket                  = aws_s3_bucket.secure.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "secure" {
  bucket = aws_s3_bucket.secure.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "secure" {
  bucket = aws_s3_bucket.secure.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.secure.arn
    }
  }
}

resource "aws_s3_bucket_logging" "secure" {
  bucket        = aws_s3_bucket.secure.id
  target_bucket = aws_s3_bucket.secure.id
  target_prefix = "access-logs/"
}

# [FAIL] Public insecure S3 bucket
resource "aws_s3_bucket" "insecure" {
  bucket        = "qualys-test-public-insecure-bucket"
  force_destroy = true

  tags = {
    Name        = "qualys-test-insecure-s3"
    Environment = "security-test"
  }
}

resource "aws_s3_bucket_public_access_block" "insecure" {
  bucket                  = aws_s3_bucket.insecure.id
  block_public_acls       = false  # MISCONFIG
  block_public_policy     = false  # MISCONFIG
  ignore_public_acls      = false  # MISCONFIG
  restrict_public_buckets = false  # MISCONFIG
}

resource "aws_s3_bucket_acl" "insecure" {
  bucket = aws_s3_bucket.insecure.id
  acl    = "public-read"  # MISCONFIG: Publicly readable
}

# MISCONFIG: No encryption, no versioning, no access logging


# ============================================================
# SECURITY GROUPS — PASS (least privilege) vs FAIL (open)
# Qualys QIDs: CID 1530, 1531, 1533, 1538
# ============================================================

# [PASS] Restrictive security group — HTTPS only from VPC CIDR
resource "aws_security_group" "secure" {
  name        = "qualys-test-secure-sg"
  description = "Secure SG — HTTPS only from trusted CIDR"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
    description = "HTTPS from VPC only"
  }

  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
    description = "HTTPS outbound only"
  }

  tags = {
    Name        = "qualys-test-secure-sg"
    Environment = "security-test"
  }
}

# [FAIL] Wide-open security group
resource "aws_security_group" "insecure" {
  name        = "qualys-test-open-sg"
  description = "Intentionally misconfigured SG for Qualys testing"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]   # MISCONFIG: SSH open to world
    description = "SSH open to world"
  }

  ingress {
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]   # MISCONFIG: RDP open to world
    description = "RDP open to world"
  }

  ingress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]   # MISCONFIG: All inbound allowed
    description = "All inbound traffic"
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "qualys-test-open-sg"
    Environment = "security-test"
  }
}


# ============================================================
# IAM — PASS (least privilege) vs FAIL (wildcard admin)
# Qualys QIDs: CID 1301, 1302, 1310
# ============================================================

# [PASS] Scoped IAM role — S3 read-only on a specific bucket
resource "aws_iam_role" "secure" {
  name = "qualys-test-secure-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = {
    Name        = "qualys-test-secure-role"
    Environment = "security-test"
  }
}

resource "aws_iam_role_policy" "secure" {
  name = "qualys-test-scoped-policy"
  role = aws_iam_role.secure.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [
        aws_s3_bucket.secure.arn,
        "${aws_s3_bucket.secure.arn}/*"
      ]
    }]
  })
}

# [FAIL] Overprivileged IAM role with wildcard actions
resource "aws_iam_role" "insecure" {
  name = "qualys-test-overprivileged-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })

  tags = {
    Name        = "qualys-test-overprivileged"
    Environment = "security-test"
  }
}

resource "aws_iam_role_policy" "insecure" {
  name = "qualys-test-wildcard-policy"
  role = aws_iam_role.insecure.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"      # MISCONFIG: Full wildcard
      Resource = "*"      # MISCONFIG: All resources
    }]
  })
}

# [FAIL] IAM user with inline admin policy, no MFA enforced
resource "aws_iam_user" "insecure" {
  name = "qualys-test-insecure-user"

  tags = {
    Name        = "qualys-test-insecure-user"
    Environment = "security-test"
  }
}

resource "aws_iam_user_policy" "insecure" {
  name = "qualys-test-user-admin"
  user = aws_iam_user.insecure.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"      # MISCONFIG: Full admin
      Resource = "*"
    }]
  })
}


# ============================================================
# RDS — PASS (private + encrypted) vs FAIL (public + plain)
# Qualys QIDs: CID 2101, 2102, 2105
# ============================================================

resource "aws_db_subnet_group" "secure" {
  name       = "qualys-test-secure-db-subnet"
  subnet_ids = [aws_subnet.private.id, aws_subnet.public.id]

  tags = {
    Name        = "qualys-test-secure-db-subnet"
    Environment = "security-test"
  }
}

# [PASS] Secure RDS — private, encrypted, backups enabled
resource "aws_db_instance" "secure" {
  identifier        = "qualys-test-secure-rds"
  engine            = "mysql"
  engine_version    = "8.0"
  instance_class    = "db.t3.micro"
  allocated_storage = 20
  username          = "admin"
  manage_master_user_password = true

  publicly_accessible     = false
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.secure.arn
  backup_retention_period = 7
  deletion_protection     = true
  multi_az                = true

  db_subnet_group_name      = aws_db_subnet_group.secure.name
  vpc_security_group_ids    = [aws_security_group.secure.id]
  skip_final_snapshot       = false
  final_snapshot_identifier = "qualys-secure-rds-final"

  tags = {
    Name        = "qualys-test-secure-rds"
    Environment = "security-test"
  }
}

# [FAIL] Insecure RDS — public, unencrypted, hardcoded password
resource "aws_db_instance" "insecure" {
  identifier        = "qualys-test-insecure-rds"
  engine            = "mysql"
  engine_version    = "8.0"
  instance_class    = "db.t3.micro"
  allocated_storage = 20
  username          = "admin"
  password          = "Password123!"  # MISCONFIG: Hardcoded credentials

  publicly_accessible     = true   # MISCONFIG: Public
  storage_encrypted       = false  # MISCONFIG: No encryption
  backup_retention_period = 0      # MISCONFIG: No backups
  deletion_protection     = false  # MISCONFIG: No protection
  multi_az                = false  # MISCONFIG: No HA

  vpc_security_group_ids = [aws_security_group.insecure.id]
  skip_final_snapshot    = true

  tags = {
    Name        = "qualys-test-insecure-rds"
    Environment = "security-test"
  }
}


# ============================================================
# EC2 — PASS (IMDSv2, private, encrypted) vs FAIL (open)
# Qualys QIDs: CID 1601, 1605, 1610
# ============================================================

resource "aws_iam_instance_profile" "secure" {
  name = "qualys-test-secure-profile"
  role = aws_iam_role.secure.name
}

# [PASS] Secure EC2 — IMDSv2 enforced, private, encrypted volume
resource "aws_instance" "secure" {
  ami           = "ami-0c02fb55956c7d316"
  instance_type = "t3.micro"
  subnet_id     = aws_subnet.private.id

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"  # IMDSv2 enforced
    http_put_response_hop_limit = 1
  }

  associate_public_ip_address = false
  iam_instance_profile        = aws_iam_instance_profile.secure.name
  vpc_security_group_ids      = [aws_security_group.secure.id]

  root_block_device {
    encrypted   = true
    kms_key_id  = aws_kms_key.secure.arn
    volume_type = "gp3"
  }

  monitoring = true

  tags = {
    Name        = "qualys-test-secure-ec2"
    Environment = "security-test"
  }
}

# [FAIL] Insecure EC2 — IMDSv2 optional, public IP, unencrypted
resource "aws_instance" "insecure" {
  ami           = "ami-0c02fb55956c7d316"
  instance_type = "t2.micro"
  subnet_id     = aws_subnet.public.id

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "optional"  # MISCONFIG: IMDSv2 not enforced
    http_put_response_hop_limit = 2           # MISCONFIG: Should be 1
  }

  associate_public_ip_address = true          # MISCONFIG: Public IP
  vpc_security_group_ids      = [aws_security_group.insecure.id]

  root_block_device {
    encrypted = false  # MISCONFIG: Unencrypted volume
  }

  monitoring = false  # MISCONFIG: No detailed monitoring

  tags = {
    Name        = "qualys-test-insecure-ec2"
    Environment = "security-test"
  }
}


# ============================================================
# CLOUDTRAIL — PASS (full) vs FAIL (minimal)
# Qualys QIDs: CID 1701, 1702, 1703
# ============================================================

# [PASS] Secure CloudTrail — multi-region, validated, encrypted
resource "aws_cloudtrail" "secure" {
  name                          = "qualys-test-secure-trail"
  s3_bucket_name                = aws_s3_bucket.secure.id
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  include_global_service_events = true
  kms_key_id                    = aws_kms_key.secure.arn

  tags = {
    Name        = "qualys-test-secure-trail"
    Environment = "security-test"
  }
}

# [FAIL] Insecure CloudTrail — single-region, no validation
resource "aws_cloudtrail" "insecure" {
  name                          = "qualys-test-insecure-trail"
  s3_bucket_name                = aws_s3_bucket.insecure.id
  is_multi_region_trail         = false  # MISCONFIG
  enable_log_file_validation    = false  # MISCONFIG
  include_global_service_events = false  # MISCONFIG

  tags = {
    Name        = "qualys-test-insecure-trail"
    Environment = "security-test"
  }
}


# ============================================================
# ALB — PASS (HTTPS + logs) vs FAIL (HTTP + no logs)
# Qualys QIDs: CID 1401, 1403
# ============================================================

# [PASS] Secure ALB — internal, access logs enabled, deletion protected
resource "aws_lb" "secure" {
  name               = "qualys-test-secure-alb"
  internal           = true
  load_balancer_type = "application"
  security_groups    = [aws_security_group.secure.id]
  subnets            = [aws_subnet.private.id]

  access_logs {
    bucket  = aws_s3_bucket.secure.id
    prefix  = "alb-logs"
    enabled = true
  }

  enable_deletion_protection = true

  tags = {
    Name        = "qualys-test-secure-alb"
    Environment = "security-test"
  }
}

# [FAIL] Insecure ALB — public, no logs, no deletion protection
resource "aws_lb" "insecure" {
  name               = "qualys-test-insecure-alb"
  internal           = false  # Public-facing
  load_balancer_type = "application"
  security_groups    = [aws_security_group.insecure.id]
  subnets            = [aws_subnet.public.id]

  access_logs {
    bucket  = aws_s3_bucket.insecure.id
    enabled = false  # MISCONFIG: No access logs
  }

  enable_deletion_protection = false  # MISCONFIG

  tags = {
    Name        = "qualys-test-insecure-alb"
    Environment = "security-test"
  }
}


# ============================================================
# OUTPUTS — Summary of resource ARNs for reference
# ============================================================

output "secure_s3_bucket" {
  value       = aws_s3_bucket.secure.arn
  description = "[PASS] Encrypted, private S3 bucket"
}

output "insecure_s3_bucket" {
  value       = aws_s3_bucket.insecure.arn
  description = "[FAIL] Public, unencrypted S3 bucket"
}

output "secure_ec2_instance" {
  value       = aws_instance.secure.id
  description = "[PASS] EC2 with IMDSv2, private, encrypted"
}

output "insecure_ec2_instance" {
  value       = aws_instance.insecure.id
  description = "[FAIL] EC2 with public IP, no IMDSv2, unencrypted"
}

output "secure_rds_endpoint" {
  value       = aws_db_instance.secure.endpoint
  description = "[PASS] Private, encrypted RDS instance"
  sensitive   = true
}

output "insecure_rds_endpoint" {
  value       = aws_db_instance.insecure.endpoint
  description = "[FAIL] Public, unencrypted RDS instance"
  sensitive   = true
}
