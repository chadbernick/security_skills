# network-exposure (port-exposed-all-interfaces, host-port, nodeport-service)

As of: 2026-12-24. CIS-Docker-5.13; CIS-K8s-5.2.13.

## What it is
- **port-exposed-all-interfaces (medium; high for the Docker API, etcd and kubelet ports):** a Compose `ports:` entry with no host IP (`"5432:5432"`) or `0.0.0.0` publishes a database, cache, queue or admin console on every interface of the host. On Linux, Docker writes its own NAT rules, so ufw or firewalld INPUT rules don't stop it. Automated scanners find an open Redis or Postgres within minutes. Ordinary web ports (80, 443, 8080 to a web app) aren't reported.
- **host-port (medium):** a Kubernetes `hostPort` binds the port on the node itself, outside Services and NetworkPolicy.
- **nodeport-service (low):** a `NodePort` Service opens the port on every node's IP.
- **flat-compose-network (surface gap):** every service on one default network, so a compromise of the web container reaches the database's admin port directly.

## Fix (change class: local)
```yaml
services:
  db:
    ports: ["127.0.0.1:5432:5432"]   # only from the host itself, for local tools
    networks: [backend]
  web:
    ports: ["8080:8080"]
    networks: [frontend, backend]
networks:
  frontend: {}
  backend: { internal: true }        # no route out, not published
```
- Usually the database doesn't need published ports at all: other services reach it by name on the shared network.
- Kubernetes: use a `ClusterIP` Service behind an Ingress or Gateway; reserve `LoadBalancer` for the edge; restrict who reaches the edge with `loadBalancerSourceRanges` or a cloud firewall.

## Verify
Rerun SCAN. From another machine: `nc -vz <host> 5432` is refused. On the host: `ss -ltnp` shows `127.0.0.1:5432`, not `0.0.0.0:5432`.
