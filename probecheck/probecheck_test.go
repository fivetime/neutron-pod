package probecheck

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	grpchealth "google.golang.org/grpc/health/grpc_health_v1"
)

func portOf(t *testing.T, rawURL string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(strings.TrimPrefix(rawURL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

// The words a tenant reads in the Unhealthy event are the kubelet's.
func TestHTTPFailureReadsAsTheKubeletWouldSayIt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("secret body"))
	}))
	defer srv.Close()

	res, msg := DoHTTP(HTTP{Host: "127.0.0.1", Port: portOf(t, srv.URL), Path: "/healthz",
		UserAgent: "kube-probe/1.36"}, time.Second)
	if res != Failure || msg != "HTTP probe failed with statuscode: 404" {
		t.Errorf("got %v %q", res, msg)
	}
}

func TestHTTPRefusedReadsAsTheKubeletWouldSayIt(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	_, msg := DoHTTP(HTTP{Host: "127.0.0.1", Port: port, Path: "/healthz"}, time.Second)
	want := fmt.Sprintf(`Get "http://127.0.0.1:%d/healthz": dial tcp 127.0.0.1:%d: connect: connection refused`, port, port)
	if msg != want {
		t.Errorf("got  %q\nwant %q", msg, want)
	}
}

// The request carries what the kubelet's does: its User-Agent, Accept */*,
// the probe's own headers, and Host from a Host header.
func TestHTTPRequestCarriesWhatTheKubeletSends(t *testing.T) {
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
	}))
	defer srv.Close()

	h := http.Header{}
	h.Add("X-Custom", "a")
	h.Add("Host", "example.test")
	res, _ := DoHTTP(HTTP{Host: "127.0.0.1", Port: portOf(t, srv.URL), Path: "/p?q=1",
		Headers: h, UserAgent: "kube-probe/1.36"}, time.Second)
	if res != Success {
		t.Fatalf("result %v", res)
	}
	if ua := got.Header.Get("User-Agent"); ua != "kube-probe/1.36" {
		t.Errorf("User-Agent %q", ua)
	}
	if a := got.Header.Get("Accept"); a != "*/*" {
		t.Errorf("Accept %q", a)
	}
	if got.Header.Get("X-Custom") != "a" || got.Host != "example.test" || got.URL.RawQuery != "q=1" {
		t.Errorf("custom %q host %q query %q", got.Header.Get("X-Custom"), got.Host, got.URL.RawQuery)
	}
}

// A redirect on the same host is followed; one to another host stops and
// passes with a warning.
func TestHTTPRedirectsAsTheKubeletFollowsThem(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/same":
			http.Redirect(w, r, "/bad", http.StatusFound)
		case "/bad":
			w.WriteHeader(http.StatusInternalServerError)
		case "/away":
			http.Redirect(w, r, "http://elsewhere.invalid/", http.StatusFound)
		}
	}))
	defer srv.Close()
	port := portOf(t, srv.URL)

	if res, msg := DoHTTP(HTTP{Host: "127.0.0.1", Port: port, Path: "/same"}, time.Second); res != Failure ||
		msg != "HTTP probe failed with statuscode: 500" {
		t.Errorf("same host: %v %q", res, msg)
	}
	if res, msg := DoHTTP(HTTP{Host: "127.0.0.1", Port: port, Path: "/away"}, time.Second); res != Warning ||
		!strings.HasPrefix(msg, "Probe terminated redirects") {
		t.Errorf("other host: %v %q", res, msg)
	}
}

func TestTCPRefusedReadsAsTheKubeletWouldSayIt(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	res, msg := DoTCP("127.0.0.1", port, time.Second)
	want := fmt.Sprintf("dial tcp 127.0.0.1:%d: connect: connection refused", port)
	if res != Failure || msg != want {
		t.Errorf("got %v %q", res, msg)
	}
}

func TestGRPCHealth(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := grpc.NewServer()
	hs := health.NewServer()
	hs.SetServingStatus("up", grpchealth.HealthCheckResponse_SERVING)
	hs.SetServingStatus("down", grpchealth.HealthCheckResponse_NOT_SERVING)
	grpchealth.RegisterHealthServer(s, hs)
	go func() { _ = s.Serve(l) }()
	defer s.Stop()
	port := l.Addr().(*net.TCPAddr).Port

	if res, msg := DoGRPC("127.0.0.1", port, "up", "kube-probe/1.36", 2*time.Second); res != Success || msg != "service healthy" {
		t.Errorf("serving: %v %q", res, msg)
	}
	if res, msg := DoGRPC("127.0.0.1", port, "down", "kube-probe/1.36", 2*time.Second); res != Failure ||
		msg != `service unhealthy (responded with "NOT_SERVING")` {
		t.Errorf("not serving: %v %q", res, msg)
	}

	bare := grpc.NewServer()
	l2, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = bare.Serve(l2) }()
	defer bare.Stop()
	if res, msg := DoGRPC("127.0.0.1", l2.Addr().(*net.TCPAddr).Port, "", "kube-probe/1.36", 2*time.Second); res != Failure ||
		!strings.HasPrefix(msg, "error: this server does not implement the grpc health protocol") {
		t.Errorf("no health service: %v %q", res, msg)
	}
}

// The address probed is the pod's own, not loopback: an application that only
// listens on 127.0.0.1 fails its probe on a real node and must here too.
func TestPodAddressIsThePodsOwn(t *testing.T) {
	defer func(f func() ([]net.Addr, error)) { interfaceAddrs = f }(interfaceAddrs)
	cidr := func(s string) net.Addr {
		ip, n, _ := net.ParseCIDR(s)
		n.IP = ip
		return n
	}
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{cidr("127.0.0.1/8"), cidr("::1/128"), cidr("fe80::1/64"),
			cidr("2001:db8::5/64"), cidr("192.168.110.20/24")}, nil
	}
	if got := PodAddress(); got != "192.168.110.20" {
		t.Errorf("PodAddress = %q, want the IPv4 pod address", got)
	}
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{cidr("127.0.0.1/8"), cidr("2001:db8::5/64")}, nil
	}
	if got := PodAddress(); got != "2001:db8::5" {
		t.Errorf("IPv6-only PodAddress = %q", got)
	}
}
