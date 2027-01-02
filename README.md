# neutron-pod

Shared parts of controllers that attach pods to OpenStack tenant networks.

| Package | |
|---|---|
| `netpol` | Kubernetes NetworkPolicy on Neutron ports |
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
| `ServiceRules` | The Service addresses a policy's egress rules allow by allowing every backend; add them before `ApplyPolicy` |
| `SameServiceInputs`, `SameBackendInputs` | Whether a Service or EndpointSlice update can change that |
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
  `ServiceRules` adds the VIP for a Service all of whose backends a policy allows. One it
  allows in part stays denied and is refused by name: the first packet goes to any backend.
  An Octavia L7 provider's backends are its workers, which the tenant cannot see: allow the
  VIP subnet on the listener port.
- Creating or deleting a security group makes ovn-northd recompute. Pace it with
  `Churn`, and leave `Pool` off below ovn-northd 25.09.
- Group names and descriptions are in production. A changed name mints a new group for
  every policy of every tenant, so `TestExistingGroupsKeepTheirNames` pins them; changing
  one is a migration.
- The anchor's resolver rules are on every port of a tenant, and reconciled for every
  tenant on a timer. An unchanged answer writes nothing, and writes take a `Churn` token.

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
