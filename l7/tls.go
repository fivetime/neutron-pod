package l7

import (
	"context"
	"fmt"

	"github.com/gophercloud/gophercloud/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"

	"github.com/fivetime/neutron-pod/tenantmsg"
)

// TLSBundlePrefix starts the Barbican name of every bundle of one load balancer: what
// CleanupBarbicanSecrets is given. In production; see README.
func TLSBundlePrefix(lbname string) string { return lbname + "_tls_" }

// DeclaresTLS reports whether the Ingress asks for a bundle at all. A spec.tls entry
// may carry only hosts, and EnsureTLS makes nothing for it. A controller that marks an
// Ingress as having bundles must go by this, or it sets the mark on such an entry and
// clears it again for ever.
func DeclaresTLS(ing *networkingv1.Ingress) bool {
	for _, t := range ing.Spec.TLS {
		if t.SecretName != "" {
			return true
		}
	}
	return false
}

// EnsureTLS mirrors every spec.tls Secret into Barbican and returns the refs in spec
// order (first = listener default, rest = SNI). read returns a Secret of the Ingress's
// namespace.
//
// It ONLY creates. Bundles of earlier certificates are removed by the caller AFTER
// EnsureListener holds the new refs: deleting them here wedged both providers in
// PENDING_UPDATE (live-caught 2026-08-07). The listener still named the old ref, the
// provider could not fetch it, and the update that would have repaired the ref was
// refused because a load balancer that is not ACTIVE is immutable.
func EnsureTLS(ctx context.Context, km *gophercloud.ServiceClient, ing *networkingv1.Ingress, lbname string,
	read func(ctx context.Context, namespace, name string) (*corev1.Secret, error)) ([]string, error) {
	var refs []string
	seen := map[string]bool{}
	for _, t := range ing.Spec.TLS {
		if t.SecretName == "" || seen[t.SecretName] {
			continue
		}
		seen[t.SecretName] = true
		sec, err := read(ctx, ing.Namespace, t.SecretName)
		if err != nil {
			return nil, tenantmsg.With(fmt.Errorf("reading TLS Secret %s: %w", t.SecretName, err),
				fmt.Sprintf("cannot read TLS Secret %s", t.SecretName))
		}
		ref, err := EnsureBarbicanSecret(ctx, km, TLSBundlePrefix(lbname)+t.SecretName, sec)
		if err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	return refs, nil
}
