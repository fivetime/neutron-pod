package netpol

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
)

// ServiceBackends is a Service with the slices that list its backends.
type ServiceBackends struct {
	Service *corev1.Service
	Slices  []*discoveryv1.EndpointSlice
}

// ServiceRules is what a policy's egress rules allow without saying so: the address
// of each Service whose backends they allow. Add the rules to the policy's own before
// ApplyPolicy, and report the refusals with the policy's own.
//
// Kubernetes judges traffic to a Service by the pod it ends up at. OVN judges the
// packet that opens a connection before its load balancer has picked that pod, so by
// the Service's own address and port, and every later packet by the pod's. A policy
// naming only the pods lets a connection continue that it never lets begin.
//
// services are the ones the policy's pods can reach, which is for the caller to say;
// addresses is ApplyPolicy's; pod finds the pod a backend names, nil when it is gone.
//
// ⚠️ Only a Service port ALL of whose backends the policy allows. The opening packet
// goes to whichever backend the load balancer picks, and for UDP that packet carries
// data: with one backend outside the policy, it would reach a pod the tenant excluded.
// Such a Service stays denied and is reported.
//
// ⚠️ The address comes from spec.clusterIP, which the API server guards, and never
// from an annotation: whoever may edit a Service could name any address there and
// have a policy opened to it.
func ServiceRules(ctx context.Context, t *Translated,
	addresses func(context.Context, PeerSelector) ([]string, error),
	services []ServiceBackends,
	pod func(ctx context.Context, namespace, name string) (*corev1.Pod, error)) ([]Rule, []Refusal, error) {
	allowed, err := egressOf(ctx, t, addresses)
	if err != nil || len(allowed) == 0 {
		return nil, nil, err
	}
	// In one order whatever order they were listed in: a tenant is told of the
	// refusals as one message, and a message that changes is told again.
	services = slices.Clone(services)
	slices.SortFunc(services, func(a, b ServiceBackends) int {
		return cmp.Or(cmp.Compare(a.Service.Namespace, b.Service.Namespace), cmp.Compare(a.Service.Name, b.Service.Name))
	})
	var out []Rule
	var refused []Refusal
	for _, s := range services {
		for _, vip := range clusterAddresses(s.Service) {
			for _, port := range s.Service.Spec.Ports {
				if allowed.cover(vip, port.Protocol, port.Port) {
					continue
				}
				in, outside, err := backends(ctx, allowed, s.Slices, vip, port, pod)
				if err != nil {
					return nil, nil, err
				}
				switch {
				case in > 0 && outside == 0:
					out = append(out, Rule{Direction: Egress,
						Peers: []Peer{{CIDR: netip.PrefixFrom(vip, vip.BitLen()).String()}},
						Ports: []Port{{Protocol: port.Protocol, Min: port.Port, Max: port.Port}}})
				case in > 0:
					refused = append(refused, Refusal{Field: "spec.egress",
						Reason: fmt.Sprintf("Service %s port %d/%s has backends this policy does not allow, so the "+
							"Service is denied altogether; the pods it does allow can be reached at their own "+
							"addresses", s.Service.Name, port.Port, port.Protocol)})
				}
			}
		}
	}
	return out, refused, nil
}

// clusterAddresses is a Service's own addresses; none for a headless one.
func clusterAddresses(svc *corev1.Service) []netip.Addr {
	ips := svc.Spec.ClusterIPs
	if len(ips) == 0 {
		ips = []string{svc.Spec.ClusterIP}
	}
	var out []netip.Addr
	for _, ip := range ips {
		if a, err := netip.ParseAddr(ip); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// backends counts the backends of one Service port that the rules allow, and those
// they do not.
func backends(ctx context.Context, allowed egress, slicesOf []*discoveryv1.EndpointSlice, vip netip.Addr, port corev1.ServicePort,
	pod func(context.Context, string, string) (*corev1.Pod, error)) (in, outside int, err error) {
	for _, s := range slicesOf {
		target := targetPort(s, port)
		if target == 0 {
			continue
		}
		for _, ep := range s.Endpoints {
			for _, address := range ep.Addresses {
				a, perr := netip.ParseAddr(address)
				if perr != nil || a.Is4() != vip.Is4() {
					continue
				}
				if allowed.cover(a, port.Protocol, target) {
					in++
					continue
				}
				// A slice trails its pods. Counting a backend that is gone would
				// take the rule away for a moment each time a pod is replaced.
				live, lerr := holds(ctx, s.Namespace, ep.TargetRef, address, pod)
				if lerr != nil {
					return 0, 0, lerr
				}
				if live {
					outside++
				}
			}
		}
	}
	return in, outside, nil
}

// targetPort is the port behind a Service port in one slice, 0 if it has none.
func targetPort(s *discoveryv1.EndpointSlice, port corev1.ServicePort) int32 {
	for _, p := range s.Ports {
		name, proto := "", corev1.ProtocolTCP
		if p.Name != nil {
			name = *p.Name
		}
		if p.Protocol != nil {
			proto = *p.Protocol
		}
		if p.Port != nil && name == port.Name && proto == port.Protocol {
			return *p.Port
		}
	}
	return 0
}

// holds reports whether the backend is still there: the pod it names runs and has that
// address. A backend naming no pod was written by hand and is taken at its word.
func holds(ctx context.Context, namespace string, ref *corev1.ObjectReference, address string,
	pod func(context.Context, string, string) (*corev1.Pod, error)) (bool, error) {
	if ref == nil || ref.Kind != "Pod" {
		return true, nil
	}
	p, err := pod(ctx, namespace, ref.Name)
	if err != nil {
		return false, fmt.Errorf("reading backend %s/%s: %w", namespace, ref.Name, err)
	}
	return p != nil && !PodFinished(p) && slices.Contains(PodAddresses(p), address), nil
}

// egress is a policy's egress rules with their peers looked up.
type egress []egressRule

type egressRule struct {
	ranges []netip.Prefix
	pods   map[netip.Addr]bool
	ports  []Port // none: every port
}

// egressOf looks up the peers of the egress rules a policy enforces.
func egressOf(ctx context.Context, t *Translated, addresses func(context.Context, PeerSelector) ([]string, error)) (egress, error) {
	if !t.Isolates[Egress] {
		return nil, nil
	}
	var out egress
	for _, r := range t.Rules {
		if r.Direction != Egress {
			continue
		}
		rule := egressRule{ports: r.Ports, pods: map[netip.Addr]bool{}}
		for _, p := range r.Peers {
			if p.CIDR != "" {
				prefix, err := netip.ParsePrefix(p.CIDR)
				if err != nil {
					continue // Neutron is the one to refuse it, when the rule is written
				}
				rule.ranges = append(rule.ranges, prefix)
				continue
			}
			found, err := addresses(ctx, p.Selector)
			if err != nil {
				return nil, err
			}
			for _, address := range found {
				if a, err := netip.ParseAddr(address); err == nil {
					rule.pods[a] = true
				}
			}
		}
		out = append(out, rule)
	}
	return out, nil
}

// cover reports whether one of the rules allows this address and port.
func (e egress) cover(a netip.Addr, proto corev1.Protocol, port int32) bool {
	return slices.ContainsFunc(e, func(r egressRule) bool {
		if !r.pods[a] && !slices.ContainsFunc(r.ranges, func(p netip.Prefix) bool { return p.Contains(a) }) {
			return false
		}
		return len(r.ports) == 0 || slices.ContainsFunc(r.ports, func(p Port) bool {
			return p.Protocol == proto && (p.Min == 0 || p.Min <= port && port <= p.Max)
		})
	})
}

// SameServiceInputs reports whether an update to a Service leaves everything
// ServiceRules reads as it was.
func SameServiceInputs(a, b *corev1.Service) bool {
	return reflect.DeepEqual(clusterAddresses(a), clusterAddresses(b)) && reflect.DeepEqual(a.Spec.Ports, b.Spec.Ports)
}

// SameBackendInputs is the same for a slice, which is rewritten whenever a pod's
// readiness turns: that changes nothing here.
func SameBackendInputs(a, b *discoveryv1.EndpointSlice) bool {
	return a.Labels[discoveryv1.LabelServiceName] == b.Labels[discoveryv1.LabelServiceName] &&
		reflect.DeepEqual(a.Ports, b.Ports) &&
		slices.EqualFunc(a.Endpoints, b.Endpoints, func(x, y discoveryv1.Endpoint) bool {
			return slices.Equal(x.Addresses, y.Addresses) && reflect.DeepEqual(x.TargetRef, y.TargetRef)
		})
}
