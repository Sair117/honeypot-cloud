output "name" {
  description = "The trail's name, hp-trail."
  value       = aws_cloudtrail.this.name
}

output "arn" {
  description = "The trail's ARN; the hub bucket's policy names it."
  value       = aws_cloudtrail.this.arn
}
