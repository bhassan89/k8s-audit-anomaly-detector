# k8s-audit-anomaly-detector

`k8saudit` reads Kubernetes API server audit logs and reports exec sessions,
anonymous access, privileged pods, secret dumps, cluster-admin bindings and
token minting. It works on files: the JSONL the API server writes, or EKS
control plane logs exported from CloudWatch. It can also learn what each user
normally does from a clean training window and flag anything new.

## Threat model

The audit log is the one record of what was done through the API, whoever
did it. An attacker who gets a foothold in a cluster usually leaves the same
trail, whatever the way in was:

1. **Discovery.** Probing the API anonymously, or with a stolen credential,
   to see what is allowed. This shows up as bursts of 401/403 and as
   anonymous requests that unexpectedly succeed.
2. **Execution.** `kubectl exec` into a pod to read its mounted service
   account token, or to run tools inside the network. The command is in the
   request URI.
3. **Escalation to the node.** A pod with `privileged: true`, `hostPID`, a
   `hostPath` of `/` or the container runtime socket, or `SYS_ADMIN` is root
   on the node it lands on, and from there every pod on that node.
4. **Collection.** Listing secrets returns their contents. A cluster-wide
   list, or dozens of gets in a few minutes, is someone emptying the vault.
5. **Persistence.** A ClusterRoleBinding to `cluster-admin`, a binding that
   grants something to `system:unauthenticated`, or a long-lived token
   minted for a powerful service account survives the original credential
   being revoked.

The rules look for each step. The baseline layer catches what the rules do
not know about: a stolen credential used from a new IP, a user touching a
namespace they never touched before, a script running far faster than a
person.

It is a detection tool, not a prevention one. Admission control (Pod
Security Admission, Kyverno, OPA Gatekeeper) should stop most of step 3, and
RBAC review (see `k8s-rbac-auditor`) should stop most of steps 2 and 4. This
finds the cases where those failed or were never set up.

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

## Example

The fixtures under `tests/fixtures` are a small synthetic cluster:
`training.jsonl` is three normal weekdays, `benign_day.jsonl` the fourth and
`attack_chain.jsonl` the fifth, with an attack in the evening. The scenario
is written out at the top of `scripts/make_fixtures.py`.

```
$ k8saudit detect tests/fixtures/benign_day.jsonl
no findings in 220 event(s)

$ k8saudit baseline build tests/fixtures/training.jsonl -o baseline.json
baseline: 6 user(s), 659 event(s), 72 x 60m bucket(s) -> baseline.json

$ k8saudit detect tests/fixtures/attack_chain.jsonl -b baseline.json --min-severity high
SEVERITY  RULE   TIME                  USER                                  SOURCE        NAMESPACE    DETAIL
critical  KA010  2026-10-09T21:03:28Z  system:anonymous                      203.0.113.50  legacy       list /api/v1/namespaces/legacy/pods code=200
critical  KA010  2026-10-09T21:03:33Z  system:anonymous                      203.0.113.50  legacy       get /api/v1/namespaces/legacy/configmaps/app-env code=200
critical  KA002  2026-10-09T21:14:03Z  system:serviceaccount:team-a:builder  198.51.100.7  kube-system  exec kube-system/aws-node-7hx2q container=aws-node command='id'
critical  KA020  2026-10-09T21:15:00Z  system:serviceaccount:team-a:builder  198.51.100.7  kube-system  create pods kube-system/node-shell: hostPID, hostPath /, privileged container app, hostNetwork
critical  KA020  2026-10-09T21:15:30Z  system:serviceaccount:team-a:builder  198.51.100.7  team-a       create pods team-a/debug-tools: container app adds NET_ADMIN,SYS_ADMIN
critical  KA002  2026-10-09T21:16:45Z  system:serviceaccount:team-a:builder  198.51.100.7  kube-system  exec kube-system/node-shell container=app command="sh -c 'cat /etc/kubernetes/kubelet.conf'"
critical  KA040  2026-10-09T21:25:00Z  system:serviceaccount:team-a:builder  198.51.100.7  -            create ClusterRoleBinding/backup-operator -> ClusterRole/cluster-admin for ServiceAccount:team-a/builder
critical  KA041  2026-10-09T21:25:40Z  system:serviceaccount:team-a:builder  198.51.100.7  legacy       create RoleBinding/legacy/public-status -> ClusterRole/view for Group:system:unauthenticated
critical  KA050  2026-10-09T21:27:40Z  system:serviceaccount:team-a:builder  198.51.100.7  kube-system  token for ServiceAccount kube-system/clusterrole-aggregation-controller expiry=86400s audiences=https://kubernetes.default.svc
high      KA060  2026-10-09T21:03:35Z  -                                     203.0.113.50  team-a       12 401s from 203.0.113.50 in 42s, user agents: curl/8.7.1
high      AN010  2026-10-09T21:10:02Z  alice@example.com                     198.51.100.7  -            35 requests in 60m bucket from 2026-10-09T21:00:00Z, baseline mean 2.4 stdev 3.3, z=9.9
high      KA001  2026-10-09T21:12:30Z  alice@example.com                     198.51.100.7  team-a       exec team-a/web-7d9f8-x2k4p container=web command="sh -c 'cat /var/run/secrets/kubernetes.io/serviceaccount/token'" (suspicious command)
high      KA003  2026-10-09T21:15:55Z  system:serviceaccount:team-a:builder  198.51.100.7  team-a       exec team-a/debug-tools container=app command='ip addr'
high      KA030  2026-10-09T21:20:00Z  system:serviceaccount:team-a:builder  198.51.100.7  -            list secrets in all namespaces
high      KA031  2026-10-09T21:20:00Z  system:serviceaccount:team-a:builder  198.51.100.7  -            15 secret reads in 1m, namespaces: *,kube-system,team-a,team-b,ci,monitoring,legacy, e.g. ...
```

Read bottom-up by time and it is the attack: alice's credential used from an
IP she has never used (AN002, medium, not shown above), a discovery sweep
fast enough to be a script (AN010), exec to read a service account token,
then that token used for everything after.

## Audit policy

Most rules work on `Metadata` level events. KA020, KA040, KA041 and the
details of KA050 need the request body, so pods, workload controllers,
bindings and `serviceaccounts/token` must be logged at `Request` level or
higher. `deploy/audit-policy.yaml` is a policy that does that while keeping
secret contents out of the log and dropping the noisiest system traffic.

## Design notes

- Files, not a live stream. Audit logs are already shipped somewhere; this
  reads what was shipped. Running it from cron over the last hour, or over a
  window during incident response, needs no cluster credentials at all.
- One request can be logged at several stages. Events are de-duplicated by
  `auditID`, keeping the latest stage, and the request body is carried over
  from an earlier stage if the latest one does not have it. Without this
  every exec session is reported twice.
- Bursts are counted with a sliding window per key (user, or source IP for
  failed logins, which have no user). Overlapping windows merge, so a long
  enumeration is one finding with a count, not one per request.
- "Allowed" means the authorizer said allow: the
  `authorization.k8s.io/decision` annotation when present, otherwise any
  response code other than 401/403. An anonymous request that got a 404 was
  still authorized to ask.
- The baseline is deliberately simple: sets of seen values per user, and a
  mean and standard deviation of requests per bucket, with empty buckets
  counted. A z-score above 4 and at least 20 requests in the bucket is a
  spike. It is easy to explain in an incident review, which matters more
  here than catching subtle drift.
- Control plane identities are trusted by default for the noisy rules
  (secrets, pod creation, tokens, 403s, all baseline checks). They are never
  trusted for exec, anonymous access or cluster-admin bindings.
- No runtime dependencies. Standard library only.

## Limitations

- **Coverage depends on the audit policy.** Without request bodies,
  KA020/KA040/KA041 see nothing. Managed control planes use the provider's
  policy, which you cannot change; check what it logs for pods and bindings
  before relying on those rules.
- **What happens inside an exec session is not logged.** The audit log has
  the initial command only. `kubectl exec -it pod -- sh` shows up as `sh`,
  and anything typed after that needs runtime detection (Falco, Tetragon).
- **Patches are not inspected.** A `kubectl patch` that adds
  `privileged: true` to a deployment, or adds a subject to an existing
  binding, carries only the patch in `requestObject`. The pods the
  controller creates from it are created by a trusted controller identity
  and skipped. Use admission control for this, or run with
  `--no-default-trust` to see the controller-created pods.
- **Static thresholds.** Burst thresholds are global, not per user. A CI
  system that legitimately reads 50 secrets on every deploy needs `--trust`
  or `--disable KA031`.
- **The baseline trusts its training data.** If the attacker was already
  active during training, their behaviour is normal by definition. Train on
  a window you have reason to believe is clean, and rebuild it regularly:
  new team members and new namespaces show up as AN001/AN003 until you do.
- **Node churn.** Autoscaled nodes get new `system:node:*` names. They are
  trusted by default for that reason; if you turn default trust off, expect
  AN001 for every new node.
- **No correlation across identities.** The tool does not link alice's exec
  to the builder service account that appears afterwards from the same IP.
  Sorting the output by time and source IP does most of that by hand.
- **Impersonation.** Findings are reported against the authenticated user,
  with the impersonated user in the exec detail. Rules do not evaluate the
  impersonated identity separately.
