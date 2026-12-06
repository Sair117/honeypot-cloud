{{/* Labels every object carries. */}}
{{- define "honeypot.labels" -}}
app.kubernetes.io/part-of: honeypot
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/instance: {{ .Release.Name }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end }}

{{/* Selector labels for one component (api or grafana). */}}
{{- define "honeypot.selector" -}}
app.kubernetes.io/name: hp-{{ . }}
{{- end }}

{{/* The full image reference: registry, repository and a required tree- tag. */}}
{{- define "honeypot.image" -}}
{{- $root := index . 0 -}}
{{- $image := index . 1 -}}
{{- $registry := required "registry is required: the hub's ECR registry, set at install time" $root.Values.registry -}}
{{- if not (regexMatch "^[0-9]{12}\\.dkr\\.ecr\\.[a-z0-9-]+\\.amazonaws\\.com$" $registry) -}}
{{- fail "registry must be an ECR registry: <account>.dkr.ecr.<region>.amazonaws.com" -}}
{{- end -}}
{{- $tag := required (printf "a tag is required for %s" $image.repository) $image.tag -}}
{{- if not (regexMatch "^tree-[0-9a-f]{12}$" $tag) -}}
{{- fail (printf "%s's tag must be tree-<12 hex> (ADR-0003), not %q" $image.repository $tag) -}}
{{- end -}}
{{- printf "%s/%s:%s" $registry $image.repository $tag -}}
{{- end }}

{{/* The restricted security context every container gets. */}}
{{- define "honeypot.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
runAsNonRoot: true
capabilities:
  drop: ["ALL"]
seccompProfile:
  type: RuntimeDefault
{{- end }}
