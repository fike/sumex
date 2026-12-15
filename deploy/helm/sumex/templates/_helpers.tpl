{{/*
Expand the name of the chart.
*/}}
{{- define "sumex.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "sumex.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "sumex.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "sumex.labels" -}}
helm.sh/chart: {{ include "sumex.chart" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: sumex
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}

{{/*
ServiceAccount name
*/}}
{{- define "sumex.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (printf "%s-control-plane" (include "sumex.fullname" .)) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Render container image reference (digest takes precedence over tag).
*/}}
{{- define "sumex.image" -}}
{{- $repo := .image.repository -}}
{{- if .image.digest -}}
{{- printf "%s@%s" $repo .image.digest -}}
{{- else -}}
{{- $tag := default (printf "v%s" .appVersion) .image.tag -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}
{{- end }}

{{/*
Control Plane internal gRPC URL inside the cluster.
*/}}
{{- define "sumex.controlPlaneGrpcUrl" -}}
{{- printf "http://%s-control-plane.%s.svc.cluster.local:%d" (include "sumex.fullname" .) .Release.Namespace (int64 .Values.controlPlane.service.grpcPort) -}}
{{- end }}
