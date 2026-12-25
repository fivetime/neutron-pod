// Package members keeps an Octavia pool holding the ready pods of a Service.
//
// Which address of a pod a load balancer can reach, and on which subnet, depends
// on how the pod got its port, so a controller answers that through Resolver. How it
// waits for a load balancer to settle stays its own too, behind Pools.
package members

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/pools"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
)

// Resolver says where a load balancer reaches one endpoint.
//
// Octavia binds a member to a subnet, and one bound to the wrong subnet drops
// traffic with nothing to show for it. So there is no empty answer: an endpoint
// whose address or subnet cannot be established is an error. The subnet is that of
// the returned address, which has to be of the family asked for: a dual-stack pod's
// other address is on another one.
type Resolver interface {
	Resolve(ctx context.Context, namespace string, ep discoveryv1.Endpoint, family corev1.IPFamily) (address, subnetID string, err error)
}

// Pools is the part of the load balancer API this package calls.
type Pools interface {
	ListMembers(ctx context.Context, poolID string) ([]pools.Member, error)
	// SetMembers replaces the pool's members with exactly this set, and returns
	// only after the load balancer has settled.
	SetMembers(ctx context.Context, lbID, poolID string, members []pools.BatchUpdateMemberOpts) error
}

// FamilyOf is the address family members need for a load balancer's address. A pool
// serves one, and the provider cannot route to a member of the other.
func FamilyOf(vipAddress string) corev1.IPFamily {
	if strings.Contains(vipAddress, ":") {
		return corev1.IPv6Protocol
	}
	return corev1.IPv4Protocol
}

// Build renders the complete member set for one Service port.
//
// Always the whole set, or an error. Octavia's batch update replaces a pool's
// members, so a list of only the endpoints that happened to resolve would take the
// others out of service.
//
// Readiness is the EndpointSlice's own ready bit, and the port is the slice's:
// neither is worked out again from the pod.
func Build(ctx context.Context, r Resolver, slices []discoveryv1.EndpointSlice, port corev1.ServicePort, family corev1.IPFamily) ([]pools.BatchUpdateMemberOpts, error) {
	var out []pools.BatchUpdateMemberOpts
	// An endpoint may be in two slices while the controller moves it.
	seen := map[key]bool{}
	for i := range slices {
		s := &slices[i]
		if string(s.AddressType) != string(family) {
			continue
		}
		number := slicePort(s, port)
		if number == 0 {
			continue // this slice does not carry the port yet
		}
		for _, ep := range s.Endpoints {
			if ep.Conditions.Ready != nil && !*ep.Conditions.Ready {
				continue
			}
			if len(ep.Addresses) == 0 {
				continue
			}
			address, subnet, err := r.Resolve(ctx, s.Namespace, ep, family)
			if err != nil {
				return nil, fmt.Errorf("member %s: %w", nameOf(ep), err)
			}
			if address == "" || subnet == "" {
				return nil, fmt.Errorf("member %s: no address or no subnet (address %q, subnet %q)", nameOf(ep), address, subnet)
			}
			k := keyOf(address, number, subnet)
			if seen[k] {
				continue
			}
			seen[k] = true
			m := pools.BatchUpdateMemberOpts{Address: address, ProtocolPort: number, SubnetID: &subnet}
			if ep.TargetRef != nil {
				m.Name = &ep.TargetRef.Name
			}
			out = append(out, m)
		}
	}
	return out, nil
}

// Sync writes the desired set if the pool holds anything else.
//
// Writing an unchanged set is not free: Octavia moves the load balancer to
// PENDING_UPDATE for it, and in that state refuses every other change as immutable.
// When the pool cannot be read the set is written, which is correct if noisy.
func Sync(ctx context.Context, p Pools, lbID, poolID string, desired []pools.BatchUpdateMemberOpts) error {
	if live, err := p.ListMembers(ctx, poolID); err == nil && Same(live, desired) {
		return nil
	}
	return p.SetMembers(ctx, lbID, poolID, desired)
}

// Same reports whether a pool holds exactly the desired set, in any order.
//
// Compared on address, port and subnet, which is what Build decides. Weight and the
// like are not written here, so a difference in them is not ours to correct.
func Same(live []pools.Member, desired []pools.BatchUpdateMemberOpts) bool {
	if len(live) != len(desired) {
		return false
	}
	count := make(map[key]int, len(live))
	for i := range live {
		count[keyOf(live[i].Address, live[i].ProtocolPort, live[i].SubnetID)]++
	}
	for i := range desired {
		subnet := ""
		if desired[i].SubnetID != nil {
			subnet = *desired[i].SubnetID
		}
		k := keyOf(desired[i].Address, desired[i].ProtocolPort, subnet)
		if count[k] == 0 {
			return false
		}
		count[k]--
	}
	return true
}

type key struct {
	address string
	port    int
	subnet  string
}

// keyOf spells the address one way: an IPv6 address has many, and one written back
// differently would read as a change on every pass.
func keyOf(address string, port int, subnet string) key {
	if a, err := netip.ParseAddr(address); err == nil {
		address = a.String()
	}
	return key{address, port, subnet}
}

// slicePort finds the Service port in a slice by name. The one port of a Service may
// be unnamed, and is unnamed in the slice too.
func slicePort(s *discoveryv1.EndpointSlice, port corev1.ServicePort) int {
	for _, p := range s.Ports {
		name := ""
		if p.Name != nil {
			name = *p.Name
		}
		if p.Port != nil && name == port.Name {
			return int(*p.Port)
		}
	}
	return 0
}

func nameOf(ep discoveryv1.Endpoint) string {
	if ep.TargetRef != nil {
		return ep.TargetRef.Name
	}
	return strings.Join(ep.Addresses, ",")
}
