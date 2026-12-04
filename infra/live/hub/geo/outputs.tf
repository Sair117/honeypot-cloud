# The parser stack (Member 1) reads these with terraform_remote_state.

output "geo_layer_arn" {
  description = "Versioned ARN of the hp-geo layer. Attach it to any Lambda that calls hp_geo.lookup()."
  value       = aws_lambda_layer_version.geo.arn
}

output "geoip_bucket_name" {
  description = "The GeoIP bucket. Lambdas using the layer get it as HP_GEO_BUCKET."
  value       = aws_s3_bucket.geoip.bucket
}

output "geoip_bucket_arn" {
  description = "ARN of the GeoIP bucket. Readers need s3:GetObject on <arn>/geoip/*."
  value       = aws_s3_bucket.geoip.arn
}

output "geoip_prefix" {
  description = "Key prefix of the databases in the bucket (HP_GEO_PREFIX)."
  value       = local.geoip_prefix
}

output "updater_function_name" {
  description = "Run it once by hand after the MaxMind parameters are set: aws lambda invoke --function-name <name> out.json"
  value       = aws_lambda_function.updater.function_name
}
