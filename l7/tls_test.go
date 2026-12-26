package l7

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"

	"github.com/gophercloud/gophercloud/v2"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/fivetime/neutron-pod/tenantmsg"
)

func withTLS(secrets ...string) *networkingv1.Ingress {
	ing := &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Namespace: "555555-shop", Name: "web"}}
	for _, s := range secrets {
		ing.Spec.TLS = append(ing.Spec.TLS, networkingv1.IngressTLS{Hosts: []string{"h"}, SecretName: s})
	}
	return ing
}

// The first ref is the listener's default certificate, so spec order is behaviour. A
// Secret named twice is one bundle, and an entry with hosts only has none.
func TestEnsureTLSKeepsSpecOrder(t *testing.T) {
	var stored []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`{"secrets": [], "total": 0}`))
			return
		}
		var body struct{ Name string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		stored = append(stored, body.Name)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{"secret_ref": "ref/" + body.Name[:len(body.Name)-11]})
	}))
	defer srv.Close()
	km := &gophercloud.ServiceClient{ProviderClient: &gophercloud.ProviderClient{HTTPClient: *srv.Client()}, Endpoint: srv.URL + "/"}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	crt := selfSigned(t, "a", key, &key.PublicKey)
	var read []string
	refs, err := EnsureTLS(context.Background(), km, withTLS("zeta", "", "alpha", "zeta"), "lb", func(_ context.Context, ns, name string) (*corev1.Secret, error) {
		read = append(read, ns+"/"+name)
		return &corev1.Secret{Data: map[string][]byte{corev1.TLSCertKey: crt,
			corev1.TLSPrivateKeyKey: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ref/lb_tls_zeta", "ref/lb_tls_alpha"}; !slices.Equal(refs, want) || len(stored) != 2 {
		t.Fatalf("refs %q (stored %q), want %q", refs, stored, want)
	}
	if want := []string{"555555-shop/zeta", "555555-shop/alpha"}; !slices.Equal(read, want) {
		t.Fatalf("read %q, want %q", read, want)
	}
}

func TestEnsureTLSNamesTheSecretItCannotRead(t *testing.T) {
	gone := errors.New(`secrets "shop-tls" not found`)
	_, err := EnsureTLS(context.Background(), nil, withTLS("shop-tls"), "lb", func(context.Context, string, string) (*corev1.Secret, error) { return nil, gone })
	if !errors.Is(err, gone) || tenantmsg.Reason(err) != "cannot read TLS Secret shop-tls" {
		t.Fatalf("%v / %q", err, tenantmsg.Reason(err))
	}
}

func TestDeclaresTLS(t *testing.T) {
	if DeclaresTLS(withTLS()) || DeclaresTLS(withTLS("")) || !DeclaresTLS(withTLS("", "a")) {
		t.Fatal("only an entry naming a Secret has a bundle")
	}
}

// Tenants have these in their manifests, and existing bundles are found by the prefix.
func TestExposureContract(t *testing.T) {
	if InternalAnnotation != "octavia.ingress.kubernetes.io/internal" ||
		FloatingIPAnnotation != "octavia.ingress.kubernetes.io/floatingip" ||
		KeepFloatingIPAnnotation != "octavia.ingress.kubernetes.io/keep-floatingip" || TLSBundlePrefix("lb") != "lb_tls_" {
		t.Fatal("a name in production changed")
	}
	// Public costs money: only an exact "false" asks for it.
	for v, want := range map[string]bool{"": true, "true": true, "False": true, "false": false} {
		if got := Internal(&networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{InternalAnnotation: v}}}); got != want {
			t.Errorf("internal=%q: %v", v, got)
		}
	}
	if !Internal(&networkingv1.Ingress{}) || KeepFloatingIP(&networkingv1.Ingress{}) ||
		!KeepFloatingIP(&networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{KeepFloatingIPAnnotation: "true"}}}) {
		t.Fatal("defaults: internal, address not kept")
	}
}
