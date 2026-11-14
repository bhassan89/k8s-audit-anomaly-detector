# k8s-audit-anomaly-detector

`k8saudit` reads Kubernetes API server audit logs and reports exec sessions,
anonymous access, privileged pods, secret dumps, cluster-admin bindings and
token minting. It works on files: the JSONL the API server writes, or EKS
control plane logs exported from CloudWatch. It can also learn what each user
normally does from a clean training window and flag anything new.

## What it checks

| ID    | Check | Severity |
|-------|-------|----------|
| KA001 | exec/attach into a pod | medium |
| KA002 | exec/attach in a sensitive namespace (default `kube-system`) | high, critical for service accounts |
| KA003 | exec/attach by a service account or anonymous | high |
| KA004 | exec/attach denied | low |
| KA010 | anonymous request allowed (health and discovery paths excluded) | critical |
| KA011 | burst of denied anonymous requests from one IP | medium |
| KA020 | pod or controller created with privileged, hostPID/Network/IPC, hostPath or dangerous capabilities | high/critical |
| KA030 | secrets listed or watched across all namespaces | high |
| KA031 | burst of secret reads by one user | high |
| KA040 | binding to `cluster-admin` | critical (ClusterRoleBinding), high (RoleBinding) |
| KA041 | binding to `system:anonymous`, `system:unauthenticated` or `system:authenticated` | critical/high |
| KA050 | service account token requested by someone other than a kubelet | high, critical in sensitive namespaces |
| KA060 | burst of 401s from one IP | high |
| KA061 | burst of 403s for one user | medium |

An exec command that reads a service account token or kubeconfig, or runs
`curl`, `wget`, `nc`, `nsenter` and similar, raises the exec finding by one
level.

With `--baseline`:

| ID    | Check | Severity |
|-------|-------|----------|
| AN001 | user not seen during training | medium |
| AN002 | first-seen source IP for a user | medium |
| AN003 | first-seen namespace for a user | low, medium for sensitive namespaces |
| AN004 | first-seen verb + resource for a user | low, medium for secrets, exec, bindings, tokens |
| AN010 | request count in a time bucket far above the user's normal rate | medium, high at twice the threshold |

`k8saudit rules` prints the same list.

## Usage

```
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'

# rules only
k8saudit detect /var/log/kubernetes/audit/audit.log

# several files, gzipped rotations, stdin
k8saudit detect audit.log audit-2026-10-08.log.gz
zcat audit-*.log.gz | k8saudit detect -

# learn a week of normal behaviour, then check today against it
k8saudit baseline build audit-week.log -o baseline.json
k8saudit baseline show baseline.json
k8saudit detect audit-today.log --baseline baseline.json

# one log, split into training and detection windows
k8saudit baseline build audit.log --until 2026-10-08T00:00:00Z -o baseline.json
k8saudit detect audit.log --since 2026-10-08T00:00:00Z -b baseline.json
```

Output is a table by default, `-o json` for machines. `--fail-on high` exits 3
if any finding is at or above that severity, so it can gate a pipeline or a
cron job. `--min-severity` drops findings below a level, `--disable
KA001,AN003` turns rules off.

Thresholds and scope:

- `--window MIN` sets the burst window (default 5 minutes). The thresholds
  are 10 secret reads, 5 denied anonymous requests, 10 401s and 20 403s in
  one window.
- `--sensitive-namespace NS` (repeatable) replaces the default `kube-system`.
- `--trust GLOB` (repeatable) adds identities to skip, e.g.
  `system:serviceaccount:argocd:*`. Control plane identities are trusted by
  default (`system:kube-controller-manager`, `system:node:*`, kube-system
  service accounts, `eks:*`); `--no-default-trust` turns that off.

### EKS

Turn on the `audit` control plane log type. The logs go to the CloudWatch
group `/aws/eks/<cluster>/cluster`, streams `kube-apiserver-audit-*`. Export
them any way that keeps one JSON object per line with the event in
`message`, for example:

```
aws logs filter-log-events \
  --log-group-name /aws/eks/prod/cluster \
  --log-stream-name-prefix kube-apiserver-audit \
  --start-time $(date -d '-1 day' +%s000) \
  --output json > audit-eks.json
k8saudit detect audit-eks.json
```

Both the `filter-log-events` document and line-per-event exports (Firehose,
`aws logs tail --format json`, S3 exports) are recognised.
