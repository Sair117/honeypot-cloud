# The hp-geo Lambda layer: the hp_geo lookup module plus the pure-Python
# maxminddb reader it uses (services/geo/layer/python). No databases: those
# are in the GeoIP bucket (bucket.tf).
#
# Any Lambda that attaches it gets `import hp_geo`. It also needs
# s3:GetObject on <geoip bucket>/geoip/* and HP_GEO_BUCKET set; see the
# stack's README.

locals {
  services_dir = "${path.module}/../../../../services"
}

data "archive_file" "geo_layer" {
  type        = "zip"
  source_dir  = "${local.services_dir}/geo/layer"
  output_path = "${path.module}/.build/hp-geo-layer.zip"
  excludes    = ["**/__pycache__/**", "**/*.pyc"]
}

resource "aws_lambda_layer_version" "geo" {
  layer_name          = "hp-geo"
  description         = "hp_geo GeoLite2 lookups + maxminddb (pure Python)"
  filename            = data.archive_file.geo_layer.output_path
  source_code_hash    = data.archive_file.geo_layer.output_base64sha256
  compatible_runtimes = ["python3.13"]

  compatible_architectures = ["arm64"]
}
