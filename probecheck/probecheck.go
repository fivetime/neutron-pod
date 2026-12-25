// Package probecheck performs one httpGet, tcpSocket or gRPC probe the way the
// kubelet does, for a controller that has to run it inside the container because
// nothing on the node can reach the pod's address.
//
// The request carries the kubelet's headers and User-Agent, redirects are followed
// the same way, and a failure is described in the same words, which are what a tenant
// reads in the Unhealthy event.
//
// The kubelet probes the pod's own address, and an empty host does too. A caller may
// name another. ⚠️ With 127.0.0.1 an application that listens only there passes, which
// on an ordinary node it would not.
//
// The logic follows k8s.io/kubernetes v1.36.3 pkg/probe/{http,tcp,grpc}
// (Apache-2.0); line references are to that version.
package probecheck

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	grpchealth "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// Result is what a probe came to. Warning passes, as it does for the kubelet.
type Result int

const (
	Success Result = iota
	Warning
	Failure
)

// maxRespBodyLength is how much of a response the kubelet reads (http.go:34).
const maxRespBodyLength = 10 << 10

// HTTP describes an httpGet probe after the pod's own values are resolved.
type HTTP struct {
	Scheme    string      // "http" or "https"; empty means http
	Host      string      // empty means the pod's address
	Port      int         // already resolved from a name
	Path      string      // as written, possibly empty
	Headers   http.Header // the probe's httpHeaders, in order
	UserAgent string      // kube-probe/<major>.<minor>
}

// DoHTTP runs an httpGet probe. The message is the kubelet's for the same
// outcome.
func DoHTTP(p HTTP, timeout time.Duration) (Result, string) {
	req, err := newHTTPRequest(p)
	if err != nil {
		return Failure, err.Error()
	}
	transport := &http.Transport{
		TLSClientConfig:    &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:  true,
		Proxy:              http.ProxyURL(nil),
		DisableCompression: true,
		DialContext:        dialer().DialContext,
	}
	client := &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: redirectChecker,
	}
	res, err := client.Do(req)
	if err != nil {
		// http.go:99 -- the error as Go words it, which is what the kubelet
		// passes on.
		return Failure, err.Error()
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, maxRespBodyLength))
	if err != nil {
		return Failure, ""
	}
	if res.StatusCode >= http.StatusOK && res.StatusCode < http.StatusBadRequest {
		if res.StatusCode >= http.StatusMultipleChoices {
			return Warning, fmt.Sprintf("Probe terminated redirects, Response body: %v", string(b))
		}
		return Success, string(b)
	}
	// http.go:121 -- never the body, by the kubelet's own rule (issue 99425).
	return Failure, fmt.Sprintf("HTTP probe failed with statuscode: %d", res.StatusCode)
}

// newHTTPRequest builds the request as request.go does.
func newHTTPRequest(p HTTP) (*http.Request, error) {
	scheme := strings.ToLower(p.Scheme)
	if scheme == "" {
		scheme = "http"
	}
	host := p.Host
	if host == "" {
		host = PodAddress()
	}
	u, err := url.Parse(p.Path)
	if err != nil {
		u = &url.URL{Path: p.Path}
	}
	u.Scheme = scheme
	u.Host = net.JoinHostPort(host, strconv.Itoa(p.Port))

	req, err := http.NewRequest("GET", u.String(), nil)
	if err != nil {
		return nil, err
	}
	headers := p.Headers.Clone()
	if headers == nil {
		headers = http.Header{}
	}
	if _, ok := headers["User-Agent"]; !ok {
		headers.Set("User-Agent", p.UserAgent)
	}
	if _, ok := headers["Accept"]; !ok {
		headers.Set("Accept", "*/*")
	} else if headers.Get("Accept") == "" {
		headers.Del("Accept")
	}
	req.Header = headers
	req.Host = headers.Get("Host")
	return req, nil
}

// redirectChecker follows redirects on the same host, up to ten, and stops at
// one to another host, which then reads as a passing 3xx (http.go:126).
func redirectChecker(req *http.Request, via []*http.Request) error {
	if req.URL.Hostname() != via[0].URL.Hostname() {
		return http.ErrUseLastResponse
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// DoTCP runs a tcpSocket probe against host (empty means the pod's address).
func DoTCP(host string, port int, timeout time.Duration) (Result, string) {
	if host == "" {
		host = PodAddress()
	}
	d := dialer()
	d.Timeout = timeout
	conn, err := d.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return Failure, err.Error()
	}
	_ = conn.Close()
	return Success, ""
}

// DoGRPC runs a gRPC probe against host (empty means the pod's address), as grpc.go
// does. A probe in a pod's spec cannot name a host for gRPC.
func DoGRPC(host string, port int, service, userAgent string, timeout time.Duration) (Result, string) {
	if host == "" {
		host = PodAddress()
	}
	opts := []grpc.DialOption{
		grpc.WithUserAgent(userAgent),
		grpc.WithBlock(), //nolint:staticcheck // as the kubelet does
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return dialer().DialContext(ctx, "tcp", addr)
		}),
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := grpc.DialContext(ctx, addr, opts...) //nolint:staticcheck // as the kubelet does
	if err != nil {
		if err == context.DeadlineExceeded {
			return Failure, fmt.Sprintf("timeout: failed to connect service %q within %v: %+v", addr, timeout, err)
		}
		return Failure, fmt.Sprintf("error: failed to connect service at %q: %+v", addr, err)
	}
	defer func() { _ = conn.Close() }()

	resp, err := grpchealth.NewHealthClient(conn).Check(
		metadata.NewOutgoingContext(ctx, make(metadata.MD)),
		&grpchealth.HealthCheckRequest{Service: service})
	if err != nil {
		if stat, ok := status.FromError(err); ok {
			switch stat.Code() {
			case codes.Unimplemented:
				return Failure, fmt.Sprintf("error: this server does not implement the grpc health protocol (grpc.health.v1.Health): %s", stat.Message())
			case codes.DeadlineExceeded:
				return Failure, fmt.Sprintf("timeout: health rpc did not complete within %v", timeout)
			}
		}
		return Failure, fmt.Sprintf("error: health rpc probe failed: %+v", err)
	}
	if resp.GetStatus() != grpchealth.HealthCheckResponse_SERVING {
		return Failure, fmt.Sprintf("service unhealthy (responded with %q)", resp.GetStatus().String())
	}
	return Success, "service healthy"
}

// dialer is the kubelet's ProbeDialer: a one-second linger, so probes do not
// pile sockets up in TIME-WAIT.
func dialer() *net.Dialer {
	return &net.Dialer{
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptLinger(int(fd), syscall.SOL_SOCKET, syscall.SO_LINGER,
					&syscall.Linger{Onoff: 1, Linger: 1})
			})
		},
	}
}

// interfaceAddrs is replaced in tests.
var interfaceAddrs = net.InterfaceAddrs

// PodAddress is the address the kubelet would probe: the pod's own. Inside
// the container that is the address on its network interface -- under Kata it
// lives in the VM the container shares, under runc in the sandbox's network
// namespace. The first IPv4 address wins, as it does for the pod's status.
//
// With none found it returns "", which dials the local system, as the kubelet
// would with an empty pod address.
func PodAddress() string {
	addrs, err := interfaceAddrs()
	if err != nil {
		return ""
	}
	var v6 string
	for _, a := range addrs {
		ipnet, ok := a.(*net.IPNet)
		if !ok || !ipnet.IP.IsGlobalUnicast() {
			continue
		}
		if ipnet.IP.To4() != nil {
			return ipnet.IP.String()
		}
		if v6 == "" {
			v6 = ipnet.IP.String()
		}
	}
	return v6
}
