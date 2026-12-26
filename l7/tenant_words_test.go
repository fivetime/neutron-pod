package l7

import (
	"context"
	"fmt"
	"testing"

	"github.com/gophercloud/gophercloud/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/fivetime/neutron-pod/tenantmsg"
)

// What only the tenant can correct must reach the tenant as it is: retrying never
// helps, and "it will be retried" would have them wait for ever.
func TestTheTenantReadsWhatOnlyTheyCanFix(t *testing.T) {
	secret := func(crt, key string) error {
		_, err := EnsureBarbicanSecret(context.Background(), &gophercloud.ServiceClient{}, "x", &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Namespace: "555555-shop", Name: "shop-tls"},
			Data:       map[string][]byte{corev1.TLSCertKey: []byte(crt), corev1.TLSPrivateKeyKey: []byte(key)}})
		return err
	}
	encode := func(crt, key string) error {
		_, err := toPKCS12([]byte(crt), []byte(key))
		return badTLSSecret("shop-tls", fmt.Errorf("encoding 555555-shop/shop-tls: %w", err), err)
	}
	tuning := func(k, v string) error {
		_, err := TuningFromAnnotations(&networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{k: v}}})
		return err
	}
	port := func(p networkingv1.ServiceBackendPort) error {
		_, err := ResolveServicePort(&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "web"}}, p)
		return err
	}
	_, noBarbican := EnsureBarbicanSecret(context.Background(), nil, "x", &corev1.Secret{})
	for _, tc := range []struct {
		err  error
		want string
	}{
		{secret("", "k"), "TLS Secret shop-tls has no tls.crt or no tls.key"},
		{encode("junk", "junk"), "TLS Secret shop-tls cannot be used: no CERTIFICATE block in tls.crt"},
		{noBarbican, "HTTPS is not enabled by the platform"},
		{port(networkingv1.ServiceBackendPort{Name: "http"}), "Service web has no port http"},
		{port(networkingv1.ServiceBackendPort{Number: 81}), "Service web has no port 81"},
		{tuning(SourceRangesAnnotation, "10.0.0.0/33"), `annotation octavia.ingress.kubernetes.io/whitelist-source-range: "10.0.0.0/33" is not a CIDR`},
		{tuning(SourceRangesAnnotation, ","), "annotation octavia.ingress.kubernetes.io/whitelist-source-range is set but contains no CIDR"},
		{tuning(TimeoutClientDataAnnotation, "5s"), `annotation octavia.ingress.kubernetes.io/timeout-client-data: "5s" is not a non-negative integer (milliseconds)`},
	} {
		if got := tenantmsg.Reason(fmt.Errorf("syncing: %w", tc.err)); got != tc.want {
			t.Errorf("got  %q\nwant %q", got, tc.want)
		}
	}
}
