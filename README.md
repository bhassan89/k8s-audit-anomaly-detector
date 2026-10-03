# k8s-audit-anomaly-detector

`k8saudit` reads Kubernetes API server audit logs and reports exec sessions,
anonymous access, privileged pods, secret dumps, cluster-admin bindings and
token minting. It works on files: the JSONL the API server writes, or EKS
control plane logs exported from CloudWatch.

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
