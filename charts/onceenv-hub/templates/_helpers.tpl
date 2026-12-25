{{- define "hub.name" -}}
{{- if contains "onceenv-hub" .Release.Name }}{{ .Release.Name | trunc 50 | trimSuffix "-" }}{{ else }}{{ printf "%s-onceenv-hub" .Release.Name | trunc 50 | trimSuffix "-" }}{{ end -}}
{{- end }}

{{- define "hub.select" -}}
app.kubernetes.io/name: onceenv-hub
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "hub.labels" -}}
{{ include "hub.select" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end }}

{{- define "hub.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end }}

{{/* A JSON string or list of strings is also valid TOML. */}}
{{- define "hub.config" -}}
public_url = {{ .Values.publicUrl | toJson }}
data_dir = "/data"
listen = "0.0.0.0:8443"
owners = {{ .Values.owners | toJson }}
{{- if .Values.tls.behindProxy }}
behind_proxy = true
trusted_proxies = {{ .Values.tls.trustedProxies | toJson }}
{{- else }}
tls_cert = "/etc/onceenv-tls/tls.crt"
tls_key = "/etc/onceenv-tls/tls.key"
{{- if .Values.grpc.enabled }}
grpc_listen = "0.0.0.0:9443"
{{- end }}
{{- if .Values.wire.enabled }}
wire_listen = "0.0.0.0:9444"
{{- end }}
{{- end }}
{{- with .Values.limits }}

[limits]
{{- range $k, $v := . }}
{{ $k }} = {{ int64 $v }}
{{- end }}
{{- end }}
{{- with .Values.extraConfig }}

{{ . }}
{{- end }}
{{- end }}
