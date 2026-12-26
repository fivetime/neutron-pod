# neutron-pod

Shared parts of controllers that attach pods to OpenStack tenant networks.

| Package | |
|---|---|
| `netpol` | Kubernetes NetworkPolicy on Neutron ports |
| `l7` | Kubernetes Ingress on Octavia L7 load balancers |
| `members` | The ready pods of a Service as an Octavia pool's members |
| `fip` | Finding, binding and giving back floating IPs |
| `credential` | Refusing a credential of another project or region |
| `tenantmsg` | What to tell a tenant when OpenStack refuses |
| `probecheck` | One httpGet, tcpSocket or gRPC probe, as the kubelet does it |

Each holds what does not depend on how a pod reaches its port. Watching objects, finding
credentials and deciding when to apply stay in the controller using it.

## netpol

### What is here

| | |
|---|---|
| `Translate` | NetworkPolicy to rules, and a `Refusal` for what cannot be expressed |
| `PolicyRules`, `IsolationOf` | Rule sets and which directions a policy isolates |
| `Neutron` | Baseline, anchor and policy groups, resolver rules, address groups, sweep, optional reuse pool |
| `ApplyPolicy` | One policy's peers and rules, in the order they have to be written |
| `PodAddresses`, `PodFinished` | Which addresses a pod adds to a peer set, and until when |
| `SamePolicyInputs` | Whether a pod update can change any of it |
| `Naming` | Whose groups these are; two controllers in a project never touch each other's |
| `Naming.ForCluster`, `ClusterTag` | The same for two clusters serving one project |
| `RefusedMessage`, `NotPreparedMessage` | What to tell the tenant, under `EventReason` |

### Semantics to keep in mind

- A security group is additive and has no deny. Anything not expressible stays denied:
  `ipBlock.except`, named ports and SCTP are refused, never widened.
- On OVN, a security group judges a connection's first packet before the load balancer
  rewrites its destination, and the packets after it by the address they are rewritten to.
  So egress through a load balancer has to allow both. Allowing only the VIP connects and
  then hangs waiting for a response; allowing only the backend pods times out on connect.
  An Octavia L7 provider's backends are its workers, which the tenant cannot see: allow the
  VIP subnet on the listener port.
- Creating or deleting a security group makes ovn-northd recompute. Pace it with
  `Churn`, and leave `Pool` off below ovn-northd 25.09.
- Group names and descriptions are in production. A changed name mints a new group for
  every policy of every tenant, so `TestExistingGroupsKeepTheirNames` pins them; changing
  one is a migration.
- The anchor's resolver rules are on every port of a tenant, and reconciled for every
  tenant on a timer. An unchanged answer writes nothing, and writes take a `Churn` token.

## l7

### What is here

| | |
|---|---|
| `Octavia` | The load balancer calls this package makes. The controller implements it, so how it waits for a load balancer to settle stays its own |
| `CollectBackends`, `ResolveServicePort`, `PoolName` | Ingress backends and the pools they map to |
| `EnsureBackendPool`, `GCStalePools` | Pools with their HTTP health monitors, and removing the ones no backend references |
| `EnsureListener` | The one listener of an Ingress, and removing the protocol it no longer serves |
| `BuildPolicies`, `SyncPolicies` | Host and path rules as ordered l7policies |
| `TuningFromAnnotations` | The upstream `octavia.ingress.kubernetes.io/*` listener annotations |
| `Internal`, `KeepFloatingIP` | The upstream exposure annotations: public only on an explicit `internal: "false"` |
| `EnsureTLS`, `DeclaresTLS` | Every TLS Secret of an Ingress, in spec order |
| `EnsureBarbicanSecret`, `CleanupBarbicanSecrets` | One TLS Secret as a PKCS12 bundle in Barbican, and removing a prefix's |

The load balancer itself stays in the controller. Members are in `members`, floating IP
operations in `fip`.

### Semantics to keep in mind

- Order within a reconcile: pools, `EnsureListener`, members, `SyncPolicies`, `GCStalePools`.
  Member changes flip a load balancer to PENDING_UPDATE, and a listener whose TLS ref needs
  repair cannot wait behind them.
- Clean up Barbican only after `EnsureListener` holds the new refs. Secrets are immutable and
  named by content, so rotation creates a new one and re-points the listener first.
- A policy with no rules matches nothing. `SyncPolicies` treats a live one as drift and rebuilds it.
- `SyncPolicies` replaces the whole set on any difference, new set in front before the old one
  goes, so a rule change does not stop the listener serving. Each write waits for the load
  balancer to settle, about 8 seconds on incus, so the change itself takes that long per object.
  An unchanged Ingress writes nothing, and `TestSyncPoliciesWritesNothingWhenConverged` holds
  it to that. Policies not named after the Ingress are left alone and end up behind ours.
- Object names are in production. A changed name recreates the objects of every Ingress, so
  `TestExistingObjectsKeepTheirNames` pins them; changing one is a migration.

## members

- `Build` returns the whole set or an error, never the part that resolved: Octavia's batch
  update replaces the pool's members.
- `Resolver` returns the address and the subnet that address is on, in the family asked for.
  A member on the wrong subnet drops traffic silently, so an empty answer is an error.
- `Sync` writes only a difference. An unchanged write still puts the load balancer in
  PENDING_UPDATE, where it refuses every other change.

## fip

- Whose an address is, and whether to `Detach` or `Delete` it, is for the controller to
  record and decide.
- `ErrNotFound` means there is none. Any other error means nobody knows, and must not lead to
  allocating another.
- `Detach` leaves an address alone once its owner has moved it to another port.
- A port takes one floating IP per external network: release what it has before `Attach`.
- `Attach` takes an address from whatever port it is on. For one a tenant named, that can be
  another load balancer's.

## credential

`Verify` refuses rather than guesses: what the caller asked to have checked and cannot be
read is a refusal. Pass an empty project or region for what is not expected.

## tenantmsg

- A refusal goes on the tenant's own object as an Event, under the reasons and sentences
  Kubernetes itself uses: `LoadBalancerFailed` for a Service or Ingress, `PodNetworkFailed`
  for a pod. When to call them stays in the controller.
- `Reason` never returns the error's own text, which names internal endpoints and IDs. Log
  the error. What `Reason` does not know becomes "it will be retried", so anything only the
  tenant can correct has to say so itself:
- The code raising such an error uses `With`, or the error type implements `Worded`. Those
  words reach the tenant as they are, and the outermost ones win.
- `QuotaExceeded` is the same sentence for a quota of another service.

## probecheck

Only the check. Getting a binary into the container and rewriting the pod's probes stay in
the controller. An empty host is the pod's own address, as it is for the kubelet; probing
127.0.0.1 instead passes an application that listens only there.
