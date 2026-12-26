package l7

import networkingv1 "k8s.io/api/networking/v1"

// Upstream octavia-ingress-controller exposure annotations, kept verbatim: tenants'
// manifests and runbooks already name them.
const (
	InternalAnnotation       = "octavia.ingress.kubernetes.io/internal"
	FloatingIPAnnotation     = "octavia.ingress.kubernetes.io/floatingip"
	KeepFloatingIPAnnotation = "octavia.ingress.kubernetes.io/keep-floatingip"
)

// Internal reports whether the Ingress stays on its VIP alone. That is the DEFAULT:
// a public address is billed and exposes a tenant endpoint to the world, so it is an
// explicit ask ("false" and nothing else), not a side effect.
func Internal(ing *networkingv1.Ingress) bool {
	return ing.Annotations[InternalAnnotation] != "false"
}

// KeepFloatingIP reports whether an address allocated for the Ingress outlives it.
func KeepFloatingIP(ing *networkingv1.Ingress) bool {
	return ing.Annotations[KeepFloatingIPAnnotation] == "true"
}
