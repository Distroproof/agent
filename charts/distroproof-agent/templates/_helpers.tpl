{{/* Names, labels and the agent's config.toml. */}}

{{- define "distroproof-agent.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "distroproof-agent.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "distroproof-agent.selectorLabels" -}}
app.kubernetes.io/name: {{ include "distroproof-agent.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "distroproof-agent.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "distroproof-agent.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: distroproof
{{- end -}}

{{- define "distroproof-agent.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "distroproof-agent.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "distroproof-agent.testNamespace" -}}
{{- default .Release.Namespace .Values.tests.namespace -}}
{{- end -}}

{{- define "distroproof-agent.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}

{{- define "distroproof-agent.secretName" -}}
{{- default (include "distroproof-agent.fullname" .) .Values.agent.existingSecret -}}
{{- end -}}

{{/* A map with every value as a string (Helm reads numbers as floats). */}}
{{- define "distroproof-agent.stringMap" -}}
{{- $out := dict -}}
{{- range $k, $v := . -}}
{{- $_ := set $out $k (toString $v) -}}
{{- end -}}
{{- toJson $out -}}
{{- end -}}

{{/* config.toml for backend = "kubernetes" (see deploy/config.example.toml). */}}
{{- define "distroproof-agent.config" -}}
{{- $name := required "agent.name is required (--set agent.name=my-cluster)" .Values.agent.name -}}
{{- $res := .Values.tests.resources | default dict -}}
{{- $kube := dict
  "namespace" (include "distroproof-agent.testNamespace" .)
  "stage_image" (include "distroproof-agent.image" .)
  "runtime_class" (.Values.tests.runtimeClassName | default "")
  "limits" (include "distroproof-agent.stringMap" ($res.limits | default dict) | fromJson)
  "requests" (include "distroproof-agent.stringMap" ($res.requests | default dict) | fromJson)
  "node_selector" (include "distroproof-agent.stringMap" (.Values.tests.nodeSelector | default dict) | fromJson)
  "tolerations" (.Values.tests.tolerations | default list)
  "image_pull_secrets" (.Values.tests.imagePullSecrets | default list)
  "image_pull_policy" .Values.tests.imagePullPolicy
  "user_namespace" .Values.tests.userNamespace
  "schedule_timeout" (int .Values.tests.scheduleTimeout)
  "pod_labels" (include "distroproof-agent.stringMap" (.Values.tests.podLabels | default dict) | fromJson)
  "pod_annotations" (include "distroproof-agent.stringMap" (.Values.tests.podAnnotations | default dict) | fromJson)
-}}
{{- $config := dict
  "api_url" .Values.agent.apiUrl
  "name" $name
  "backend" "kubernetes"
  "token_env" "DISTROPROOF_AGENT_TOKEN"
  "concurrency" (int .Values.agent.concurrency)
  "work_dir" "/var/lib/distroproof-agent"
  "shutdown_grace_seconds" (int .Values.shutdownGraceSeconds)
  "dns" (.Values.tests.dnsServers | default list)
  "limits" (dict "tmp_size" (toString .Values.tests.tmpSize))
  "telemetry" (dict "log_format" .Values.agent.logFormat "listen" (printf "0.0.0.0:%d" (int .Values.metrics.port)) "summary_seconds" 900)
  "kubernetes" $kube
  "custom_images" (dict "enabled" (.Values.customImages.enabled | default false) "allowed_registries" (.Values.customImages.allowedRegistries | default list) "blocked_registries" (.Values.customImages.blockedRegistries | default list) "allow_internal_registries" (.Values.customImages.allowInternalRegistries | default false))
  "distros" (include "distroproof-agent.stringMap" (required "distros must list at least one system" .Values.distros) | fromJson)
-}}
{{- toToml $config -}}
{{- end -}}

{{/* NetworkPolicy port ranges: every port except networkPolicy.blockedPorts. */}}
{{- define "distroproof-agent.allowedPorts" -}}
{{- $blocked := list -}}
{{- range .Values.networkPolicy.blockedPorts -}}
{{- $blocked = append $blocked (printf "%05d" (int .)) -}}
{{- end -}}
{{- $start := 1 -}}
{{- range $proto := list "TCP" "UDP" -}}
{{- $start = 1 -}}
{{- range (sortAlpha (uniq $blocked)) -}}
{{- $p := atoi . -}}
{{- if gt $p $start }}
- protocol: {{ $proto }}
  port: {{ $start }}
{{- if gt (sub $p 1) $start }}
  endPort: {{ sub $p 1 }}
{{- end -}}
{{- end -}}
{{- $start = add $p 1 -}}
{{- end -}}
{{- if le $start 65535 }}
- protocol: {{ $proto }}
  port: {{ $start }}
{{- if lt $start 65535 }}
  endPort: 65535
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* "cpu 250m, memory 256Mi" from a resource map (NOTES). */}}
{{- define "distroproof-agent.resourceList" -}}
{{- $parts := list -}}
{{- range $k, $v := . -}}
{{- $parts = append $parts (printf "%s %v" $k $v) -}}
{{- end -}}
{{- join ", " $parts -}}
{{- end -}}
