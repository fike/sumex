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
{{- $scheme := ternary "https" "http" .Values.controlPlane.grpcTls.enabled -}}
{{- printf "%s://%s-control-plane.%s.svc.cluster.local:%d" $scheme (include "sumex.fullname" .) .Release.Namespace (int64 .Values.controlPlane.service.grpcPort) -}}
{{- end }}

{{/*
Control Plane internal HTTP URL inside the cluster (used for remote L2 CAS sccache).
*/}}
{{- define "sumex.controlPlaneHttpUrl" -}}
{{- printf "http://%s-control-plane.%s.svc.cluster.local:%d" (include "sumex.fullname" .) .Release.Namespace (int64 .Values.controlPlane.service.httpPort) -}}
{{- end }}

{{/*
Control Plane gRPC TLS Secret name (explicit or cert-manager generated).
*/}}
{{- define "sumex.controlPlaneGrpcTlsSecret" -}}
{{- default (printf "%s-cp-grpc-tls" (include "sumex.fullname" .)) .Values.controlPlane.grpcTls.existingSecret -}}
{{- end }}

{{/*
Worker Pool gRPC TLS Secret name (explicit or cert-manager generated).
*/}}
{{- define "sumex.workerGrpcTlsSecret" -}}
{{- default (printf "%s-worker-grpc-tls" (include "sumex.fullname" .)) .Values.workerPool.grpcTls.existingSecret -}}
{{- end }}

{{/*
Kata Pool gRPC TLS Secret name (explicit or cert-manager generated).
*/}}
{{- define "sumex.kataGrpcTlsSecret" -}}
{{- default (printf "%s-kata-grpc-tls" (include "sumex.fullname" .)) .Values.kataPool.grpcTls.existingSecret -}}
{{- end }}

{{/*
Effective Control Plane gRPC TLS SAN override when dialing worker/Kata pods by POD_IP.
*/}}
{{- define "sumex.controlPlaneGrpcTlsDomain" -}}
{{- if .Values.controlPlane.grpcTls.domainName -}}
{{- .Values.controlPlane.grpcTls.domainName -}}
{{- else if .Values.controlPlane.grpcTls.enabled -}}
{{- $wpOn := .Values.workerPool.enabled -}}
{{- $kpOn := .Values.kataPool.enabled -}}
{{- $wpCertMgr := and $wpOn .Values.workerPool.grpcTls.enabled .Values.workerPool.grpcTls.certManager.enabled (empty .Values.workerPool.grpcTls.certManager.dnsNames) -}}
{{- $kpCertMgr := and $kpOn .Values.kataPool.enabled .Values.kataPool.grpcTls.enabled .Values.kataPool.grpcTls.certManager.enabled (empty .Values.kataPool.grpcTls.certManager.dnsNames) -}}
{{- if and $wpCertMgr $kpCertMgr -}}
{{- printf "%s-worker.%s.pod.cluster.local" (include "sumex.fullname" .) .Release.Namespace -}}
{{- else if and $wpCertMgr (not $kpOn) -}}
{{- printf "%s-worker-%s.%s.svc.cluster.local" (include "sumex.fullname" .) .Values.workerPool.pool .Release.Namespace -}}
{{- else if and $kpCertMgr (not $wpOn) -}}
{{- printf "%s-kata-pool.%s.svc.cluster.local" (include "sumex.fullname" .) .Release.Namespace -}}
{{- end -}}
{{- end -}}
{{- end }}

{{/*
Parse a Kubernetes memory quantity (Ti, Gi, Mi, Ki, T, G, M, k, or plain bytes) into integer bytes.
Fails closed on empty, negative, or unsupported formats.
*/}}
{{- define "sumex.quantityToBytes" -}}
{{- $raw := trim (toString .) -}}
{{- if not (regexMatch "^[0-9]+(\\.[0-9]+)?(Ti|Gi|Mi|Ki|T|G|M|k)?$" $raw) -}}
{{- fail (printf "invalid Kubernetes memory quantity %q (expected non-negative number with optional Ti/Gi/Mi/Ki/T/G/M/k suffix)" $raw) -}}
{{- end -}}
{{- $numStr := regexFind "^[0-9]+(\\.[0-9]+)?" $raw -}}
{{- $unit := trimPrefix $numStr $raw -}}
{{- $mult := 1 -}}
{{- if eq $unit "Ti" -}}{{- $mult = 1099511627776 -}}
{{- else if eq $unit "Gi" -}}{{- $mult = 1073741824 -}}
{{- else if eq $unit "Mi" -}}{{- $mult = 1048576 -}}
{{- else if eq $unit "Ki" -}}{{- $mult = 1024 -}}
{{- else if eq $unit "T" -}}{{- $mult = 1000000000000 -}}
{{- else if eq $unit "G" -}}{{- $mult = 1000000000 -}}
{{- else if eq $unit "M" -}}{{- $mult = 1000000 -}}
{{- else if eq $unit "k" -}}{{- $mult = 1000 -}}
{{- end -}}
{{- printf "%.0f" (mulf (float64 $numStr) (float64 $mult)) -}}
{{- end }}

{{/*
Validate optional declarative TOML ConfigMap settings fail-closed.
*/}}
{{- define "sumex.validateConfig" -}}
{{- $name := .name -}}
{{- $cfg := .cfg -}}
{{- if $cfg.enabled -}}
{{- $hasExisting := not (empty $cfg.existingConfigMap) -}}
{{- $hasContent := not (empty $cfg.content) -}}
{{- if and $hasExisting $hasContent -}}
{{- fail (printf "%s.existingConfigMap and %s.content are mutually exclusive" $name $name) -}}
{{- end -}}
{{- if and (not $hasExisting) (not $hasContent) -}}
{{- fail (printf "%s.enabled requires either %s.existingConfigMap or %s.content" $name $name $name) -}}
{{- end -}}
{{- if or (empty $cfg.key) (not (regexMatch "^[A-Za-z0-9._-]+$" $cfg.key)) (contains ".." $cfg.key) (eq $cfg.key ".") -}}
{{- fail (printf "%s.key %q must match ^[A-Za-z0-9._-]+$ without '..' segments" $name $cfg.key) -}}
{{- end -}}
{{- if or (empty $cfg.mountPath) (not (hasPrefix "/" $cfg.mountPath)) (eq (trimSuffix "/" $cfg.mountPath) "") (contains ".." $cfg.mountPath) -}}
{{- fail (printf "%s.mountPath %q must be a non-root absolute path without '..' segments" $name $cfg.mountPath) -}}
{{- end -}}
{{- end -}}
{{- end }}
