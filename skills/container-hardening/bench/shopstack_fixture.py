"""ShopStack: a synthetic multi-service repo (multi-stage Dockerfiles, Compose, Kubernetes) for the benchmark.

Next to the weak services are safe twins: the same constructs written the hardened way (a multi-stage
Dockerfile, two Compose services, a Kubernetes namespace). The benchmark scores recall on the weaknesses and
counts any finding of the mirrored rules on a twin as a false positive. It is generated at run time and
never stored, so no file in the skill looks like a vulnerable app or a real credential; the fake values are
assembled from pieces.
"""
from __future__ import annotations

from pathlib import Path

D = "sha256:" + "c0ffee" * 10 + "c0ff"
PW = "pr0d-" + "Passw0rd-" + "2026"
LIVE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc"

FILES = {
    # ---------------------------------------------------------------- api: the weak service
    "services/api/Dockerfile": f"""\
FROM node:20 AS build
ARG NPM_TOKEN
WORKDIR /src
COPY package*.json ./
RUN echo "//registry.npmjs.org/:_authToken=${{NPM_TOKEN}}" > .npmrc && npm ci
COPY . .
RUN npm run build

FROM node:20-slim
WORKDIR /app
COPY . .
RUN apt-get update && \\
    # the vendor's one-line installer
    curl -fsSL https://get.example-apm.io/install.sh | bash
COPY --from=build /src/dist ./dist
CMD ["node", "dist/server.js"]
""",
    "services/api/.env": f"STRIPE_KEY={LIVE}\n",
    "services/api/package.json": "{}\n",
    # ---------------------------------------------------------------- web: the safe twin
    "services/web/Dockerfile": f"""\
FROM node:20@{D} AS build
WORKDIR /src
COPY package*.json ./
RUN --mount=type=secret,id=npm,target=/root/.npmrc npm ci
COPY src/ ./src/
RUN npm run build

FROM gcr.io/distroless/nodejs20-debian12:nonroot@{D}
COPY --from=build /src/dist /app
CMD ["/app/server.js"]
""",
    "services/web/.dockerignore": ".git\n**/.env*\n**/*.pem\n**/node_modules\n",
    "services/web/.env": "PLACEHOLDER=1\n",
    "services/web/package.json": "{}\n",
    # ---------------------------------------------------------------- compose
    "compose.yaml": f"""\
x-hardening: &hardening
  security_opt: ["no-new-privileges:true"]
  cap_drop: [ALL]
  read_only: true
  mem_limit: 512m
  pids_limit: 256

services:
  web: {{ <<: *hardening, build: ./services/web, ports: ["8080:8080"], environment: {{DB_PASSWORD_FILE: /run/secrets/db}} }}
  api:
    build: ./services/api
    user: root
    cap_add: [CAP_SYS_ADMIN]
    security_opt: ["no-new-privileges:false", "seccomp:unconfined"]
    environment:
      DATABASE_URL: postgres://shop:{PW}@db:5432/shop
      AUTH_PROVIDER: okta
  agent:
    image: example/log-agent:latest
    volumes:
      - /run/containerd/containerd.sock:/run/containerd/containerd.sock:ro
      - /:/host:ro
  cache:
    <<: *hardening
    image: redis:7.2@{D}
    user: "999"
    ports: ["6379:6379"]
  db:
    <<: *hardening
    image: postgres:16@{D}
    user: "999"
    ports: ["127.0.0.1:5432:5432"]
""",
    # ---------------------------------------------------------------- kubernetes: weak namespace "shop"
    "k8s/shop/api.yaml": f"""\
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api
  namespace: shop
spec:
  selector:
    matchLabels: {{app: api}}
  template:
    metadata:
      labels: {{app: api}}
    spec:
      serviceAccountName: api
      containers:
      - name: api
        image: registry.example.com/shop/api:latest
        env:
        - name: STRIPE_KEY
          value: "{LIVE}"
        volumeMounts:
        - {{name: runtime, mountPath: /run/containerd}}
      volumes:
      - name: runtime
        hostPath:
          path: /run/containerd
---
apiVersion: v1
kind: Service
metadata: {{name: api, namespace: shop}}
spec:
  type: LoadBalancer
  selector: {{app: api}}
  ports: [{{port: 443, targetPort: 8443}}]
""",
    "k8s/shop/worker.yaml": f"""\
apiVersion: v1
kind: ServiceAccount
metadata: {{name: worker, namespace: shop}}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {{name: worker-reader}}
rules:
- apiGroups: [""]
  resources: ["secrets", "configmaps"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {{name: worker-reader}}
roleRef: {{apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: worker-reader}}
subjects:
- {{kind: ServiceAccount, name: worker, namespace: shop}}
---
apiVersion: batch/v1
kind: CronJob
metadata: {{name: worker, namespace: shop}}
spec:
  schedule: "*/5 * * * *"
  jobTemplate:
    spec:
      template:
        metadata:
          labels: {{app: worker}}
        spec:
          serviceAccountName: worker
          restartPolicy: Never
          containers:
          - name: worker
            image: registry.example.com/shop/worker:1.4.0@{D}
            securityContext:
              runAsUser: 0
              capabilities:
                add: ["CAP_SYS_PTRACE"]
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata: {{name: worker-hooks, namespace: shop}}
spec:
  rules:
  - http:
      paths:
      - path: /hooks
        pathType: Prefix
        backend: {{service: {{name: worker, port: {{number: 80}}}}}}
---
apiVersion: v1
kind: Service
metadata: {{name: worker, namespace: shop}}
spec:
  selector: {{app: worker}}
  ports: [{{port: 80}}]
""",
    "k8s/shop/netpol.yaml": """\
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: allow-out, namespace: shop}
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
  egress:
  - to:
    - ipBlock: {cidr: 0.0.0.0/0}
""",
    "k8s/shop/secret.yaml": f"""\
apiVersion: v1
kind: Secret
metadata: {{name: db, namespace: shop}}
stringData:
  password: "{PW}"
""",
    "k8s/shop/exporter.yaml": f"""\
apiVersion: v1
kind: ServiceAccount
metadata:
  name: exporter
  namespace: shop
automountServiceAccountToken: false
---
apiVersion: apps/v1
kind: Deployment
metadata: {{name: exporter, namespace: shop}}
spec:
  selector:
    matchLabels: {{app: exporter}}
  template:
    metadata:
      labels: {{app: exporter}}
    spec:
      serviceAccountName: exporter
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile: {{type: RuntimeDefault}}
      containers:
      - name: exporter
        image: registry.example.com/shop/exporter:3.1.0@{D}
        securityContext:
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities: {{drop: [ALL]}}
        resources: {{limits: {{memory: 128Mi}}}}
---
apiVersion: v1
kind: Service
metadata: {{name: exporter, namespace: shop}}
spec:
  type: LoadBalancer
  selector: {{app: exporter}}
  ports: [{{port: 443}}]
""",
    "eksctl/cluster.yaml": """\
apiVersion: eksctl.io/v1alpha5
kind: ClusterConfig
metadata: {name: shop-prod, region: us-east-1}
iam:
  withOIDC: true
  serviceAccounts:
  - metadata: {name: exporter, namespace: shop}
    attachPolicyARNs: ["arn:aws:iam::aws:policy/AdministratorAccess"]
""",
    # ---------------------------------------------------------------- kubernetes: safe twin namespace "web"
    "k8s/web/web.yaml": f"""\
apiVersion: apps/v1
kind: Deployment
metadata: {{name: web, namespace: web}}
spec:
  selector:
    matchLabels: {{app: web}}
  template:
    metadata:
      labels: {{app: web}}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        seccompProfile: {{type: RuntimeDefault}}
      containers:
      - name: web
        image: registry.example.com/shop/web:2.0.1@{D}
        securityContext:
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities: {{drop: [ALL]}}
        resources: {{limits: {{memory: 256Mi}}}}
        env:
        - name: DB_PASSWORD
          valueFrom: {{secretKeyRef: {{name: db, key: password}}}}
        - name: AUTH_ENABLED
          value: "true"
        volumeMounts: [{{name: tmp, mountPath: /tmp}}]
      volumes: [{{name: tmp, emptyDir: {{}}}}]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {{name: default-deny, namespace: web}}
spec:
  podSelector: {{}}
  policyTypes: [Ingress, Egress]
  egress:
  - to:
    - ipBlock: {{cidr: 0.0.0.0/0, except: [169.254.169.254/32]}}
    ports: [{{port: 443}}]
---
apiVersion: v1
kind: Secret
metadata: {{name: db, namespace: web}}
stringData:
  password: "${{DB_PASSWORD}}"
---
apiVersion: v1
kind: ConfigMap
metadata: {{name: web, namespace: web}}
data:
  AUTH_PROVIDER: okta
  TOKEN_TTL: "3600"
  SESSION_SECRET_PATH: /var/run/secrets/session
""",
}


def write(root: Path) -> Path:
    for rel, text in FILES.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root
