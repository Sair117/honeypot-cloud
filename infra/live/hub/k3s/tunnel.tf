# The Grafana tunnel: a Session Manager document that forwards a port on your
# computer to Grafana's NodePort (30300) on a node, and to nothing else.
#
# AWS's own AWS-StartPortForwardingSession lets the caller pick any port on
# the node (the k3s API, the kubelet). hp-team may start sessions only with
# this document (bootstrap/hub/hp_team.tf), so teammates get Grafana and
# nothing more: no shell, no other port. scripts/grafana.sh and grafana.ps1
# use it.

resource "aws_ssm_document" "grafana_tunnel" {
  #checkov:skip=CKV_AWS_112:A port-forwarding document has no shell session to encrypt with a KMS key (customer-managed keys are on the never-use list); Session Manager's own channel is TLS
  #checkov:skip=CKV_AWS_113:Session logs record shell sessions; a port-forward to Grafana has none
  name            = "hp-grafana-tunnel"
  document_type   = "Session"
  document_format = "JSON"

  content = jsonencode({
    schemaVersion = "1.0"
    description   = "Grafana only: forwards a local port to Grafana's NodePort 30300 on a k3s node"
    sessionType   = "Port"
    parameters = {
      localPortNumber = {
        type           = "String"
        description    = "The port on your computer: Grafana is then at http://localhost:<port>"
        allowedPattern = "^([1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$"
        default        = "3000"
      }
    }
    properties = {
      # deploy/honeypot/values.yaml, grafana.service.nodePort. Fixed: the
      # caller can't choose another port on the node.
      portNumber      = "30300"
      type            = "LocalPortForwarding"
      localPortNumber = "{{ localPortNumber }}"
    }
  })
}
