{{/*
A serving Deployment (web, ingest, gate): one image, the URLconf picked by
KUBEPOSTURE_COMPONENT when components.split is on. docs/components.md.
Takes (dict "root" $ "component" "<name>" "spec" <values block>).
*/}}
{{- define "kubeposture.serving" -}}
{{- $root := .root -}}
{{- $c := .component -}}
{{- $spec := .spec -}}
{{- $metricsPort := int $root.Values.monitoring.metricsPort -}}
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ include "kubeposture.fullname" $root }}-{{ $c }}
  labels:
    {{- include "kubeposture.labels" $root | nindent 4 }}
    app.kubernetes.io/component: {{ $c }}
spec:
  {{- if not (and (eq $c "web") $root.Values.web.autoscaling.enabled) }}
  replicas: {{ $spec.replicaCount }}
  {{- end }}
  selector:
    matchLabels:
      {{- include "kubeposture.selectorLabels" $root | nindent 6 }}
      app.kubernetes.io/component: {{ $c }}
  template:
    metadata:
      {{- with $root.Values.podAnnotations }}
      annotations:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      labels:
        {{- include "kubeposture.selectorLabels" $root | nindent 8 }}
        app.kubernetes.io/component: {{ $c }}
        {{- with $root.Values.podLabels }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
    spec:
      {{- with $root.Values.imagePullSecrets }}
      imagePullSecrets:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      serviceAccountName: {{ include "kubeposture.serviceAccountName" $root }}
      securityContext:
        {{- include "kubeposture.podSecurityContext" $root | nindent 8 }}
      initContainers:
        {{- include "kubeposture.waitForDb" $root | nindent 8 }}
        {{- include "kubeposture.waitForMigrations" $root | nindent 8 }}
      containers:
        - name: {{ $c }}
          image: "{{ $root.Values.image.repository }}:{{ $root.Values.image.tag | default $root.Chart.AppVersion }}"
          imagePullPolicy: {{ $root.Values.image.pullPolicy }}
          command:
            {{- $cmd := $root.Values.web.command }}
            {{- if $metricsPort }}
            {{- $cmd = concat $cmd (list "--bind" (printf "0.0.0.0:%d" $metricsPort)) }}
            {{- end }}
            {{- toYaml $cmd | nindent 12 }}
          env:
            {{- include "kubeposture.env" $root | nindent 12 }}
            {{- if $root.Values.components.split }}
            - name: KUBEPOSTURE_COMPONENT
              value: {{ $c | quote }}
            {{- end }}
            {{- if $metricsPort }}
            - name: METRICS_PORT
              value: {{ $metricsPort | quote }}
            {{- end }}
          ports:
            - name: http
              containerPort: 8000
              protocol: TCP
            {{- if $metricsPort }}
            - name: metrics
              containerPort: {{ $metricsPort }}
              protocol: TCP
            {{- end }}
          {{- with $root.Values.web.livenessProbe }}
          livenessProbe:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          {{- with $root.Values.web.readinessProbe }}
          readinessProbe:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          securityContext:
            {{- include "kubeposture.securityContext" $root | nindent 12 }}
          resources:
            {{- toYaml $spec.resources | nindent 12 }}
          volumeMounts:
            {{- include "kubeposture.volumeMounts" $root | nindent 12 }}
      volumes:
        {{- include "kubeposture.volumes" $root | nindent 8 }}
      {{- if $root.Values.zoneSpread }}
      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: topology.kubernetes.io/zone
          whenUnsatisfiable: ScheduleAnyway
          labelSelector:
            matchLabels:
              {{- include "kubeposture.selectorLabels" $root | nindent 14 }}
              app.kubernetes.io/component: {{ $c }}
      {{- end }}
      {{- with $root.Values.nodeSelector }}
      nodeSelector:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $root.Values.affinity }}
      affinity:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with $root.Values.tolerations }}
      tolerations:
        {{- toYaml . | nindent 8 }}
      {{- end }}
{{- end }}

{{/*
The Service of a serving component. web keeps the release's plain name.
*/}}
{{- define "kubeposture.servingService" -}}
{{- $root := .root -}}
{{- $c := .component -}}
apiVersion: v1
kind: Service
metadata:
  name: {{ include "kubeposture.fullname" $root }}{{ if ne $c "web" }}-{{ $c }}{{ end }}
  labels:
    {{- include "kubeposture.labels" $root | nindent 4 }}
    app.kubernetes.io/component: {{ $c }}
spec:
  type: {{ $root.Values.service.type }}
  ports:
    - port: {{ $root.Values.service.port }}
      targetPort: http
      protocol: TCP
      name: http
    {{- if $root.Values.monitoring.metricsPort }}
    - port: {{ $root.Values.monitoring.metricsPort }}
      targetPort: metrics
      protocol: TCP
      name: metrics
    {{- end }}
  selector:
    {{- include "kubeposture.selectorLabels" $root | nindent 4 }}
    app.kubernetes.io/component: {{ $c }}
{{- end }}

{{/*
Serving components, in order: web, then ingest and gate when split.
*/}}
{{- define "kubeposture.servingComponents" -}}
{{- if .Values.components.split -}}
web ingest gate
{{- else -}}
web
{{- end -}}
{{- end }}
