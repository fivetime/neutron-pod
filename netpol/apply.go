package netpol

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"sort"

	corev1 "k8s.io/api/core/v1"
)

// ApplyPolicy writes what one policy allows: the address group of each peer set it
// names, then the rules pointing at them. It returns the id of the security group
// holding the rules, or "" for a policy that allows nothing, which needs no group: the
// pods it isolates carry the anchor alone.
//
// addresses answers which pod addresses a selector stands for now, and is where a
// controller decides which namespaces belong together.
//
// ⚠️ Record the id only once this has returned without an error, and give a pod no
// group before that. A policy whose rules are half written would leave the pod with
// less than it is allowed, or with a group that does not exist.
func (n *Neutron) ApplyPolicy(ctx context.Context, namespace, name string, t *Translated,
	addresses func(context.Context, PeerSelector) ([]string, error)) (string, error) {
	set := PolicyRules(t)
	keys := make([]string, 0, len(set.Peers))
	for k := range set.Peers {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	peers := make(map[string]string, len(keys))
	for _, k := range keys {
		// Resolved before the group is made: a question that fails should leave
		// nothing behind in the project.
		want, err := addresses(ctx, set.Peers[k])
		if err != nil {
			return "", err
		}
		id, err := n.EnsureAddressGroup(ctx, n.Naming.PeerGroup(k))
		if err != nil {
			return "", err
		}
		if err := n.SyncAddresses(ctx, id, want); err != nil {
			return "", err
		}
		peers[k] = id
	}
	if set.Empty() {
		return "", nil
	}
	return n.EnsureRuleSet(ctx, n.Naming.PolicyGroup(namespace, name), namespace+"/"+name, set, peers)
}

// PodAddresses is every address a pod answers on, for a peer's address group. A
// dual-stack pod has two, and Status.PodIP is only the first. A pod with none yet
// gives none: Neutron refuses an empty address, and with it the whole set.
func PodAddresses(pod *corev1.Pod) []string {
	var out []string
	for _, a := range pod.Status.PodIPs {
		if a.IP != "" {
			out = append(out, a.IP)
		}
	}
	if len(out) == 0 && pod.Status.PodIP != "" {
		out = append(out, pod.Status.PodIP)
	}
	return out
}

// PodFinished says a pod is no longer anyone's peer. Its object keeps its address
// after its port is gone, and Neutron may give that address to another pod, which
// would inherit what this one was allowed.
func PodFinished(pod *corev1.Pod) bool {
	return pod.Status.Phase == corev1.PodSucceeded || pod.Status.Phase == corev1.PodFailed
}

// SamePolicyInputs reports whether a pod changed in nothing a policy looks at: labels
// decide which policies select it, its addresses and whether it has finished decide what
// a peer set holds. Status otherwise churns constantly and means nothing here.
func SamePolicyInputs(a, b *corev1.Pod) bool {
	return maps.Equal(a.Labels, b.Labels) && slices.Equal(PodAddresses(a), PodAddresses(b)) &&
		PodFinished(a) == PodFinished(b)
}

// ClusterTag is a cluster id as eight hex characters, for names that are matched by
// prefix. Spelled out, "east" is a prefix of "east-2" and one cluster would sweep the
// other's; a fixed width cannot be. Empty for no id.
func ClusterTag(id string) string {
	if id == "" {
		return ""
	}
	h := sha256.Sum256([]byte(id))
	return hex.EncodeToString(h[:4])
}

// ForCluster is this naming for one of several clusters serving the same project.
// Without it, same-named policies share a group and each cluster sweeps the other's.
// No id keeps the names as they are.
//
// ⚠️ Setting or changing the id on a cluster that already has groups abandons them:
// ports move to new ones and nothing sweeps the old.
func (n Naming) ForCluster(id string) Naming {
	if id == "" {
		return n
	}
	return Naming{Prefix: n.Prefix + "-" + ClusterTag(id), Product: n.Product + ":" + id}
}
