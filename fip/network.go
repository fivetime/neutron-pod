package fip

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/external"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/extensions/layer3/routers"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/networks"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/ports"
	"github.com/gophercloud/gophercloud/v2/openstack/networking/v2/subnets"
)

// Which external network a floating IP comes from is not configured anywhere. Neutron
// binds one only through a router that has an interface on the port's subnet and its
// gateway on that network, so the network is read from the router. A configured id
// could only repeat that, or be wrong.
var (
	// ErrNoGateway says the routers of the subnet were read and none has an external
	// gateway. Neutron would refuse a floating IP from any network.
	ErrNoGateway = errors.New("the subnet's router has no external gateway")
	// ErrAmbiguous says the subnet's routers lead to different external networks and
	// none of them is the subnet's gateway.
	ErrAmbiguous = errors.New("the subnet's routers lead to different external networks")
	// ErrNotVisible says the question has no answer with this credential: the router
	// belongs to another project, or the subnet shows no router interface, which a
	// network shared by another project looks like too.
	ErrNotVisible = errors.New("the subnet's router cannot be read")
)

// interfaceOwners is neutron-lib's ROUTER_INTERFACE_OWNERS.
var interfaceOwners = []string{
	"network:router_interface",
	"network:ha_router_replicated_interface",
	"network:router_interface_distributed",
}

// ExternalNetwork finds the external network a floating IP for an address on this
// subnet comes from. The router that is the subnet's gateway decides, as it does for
// Neutron; without one that has a gateway, the others do if they agree.
//
// ErrNoGateway, ErrAmbiguous and ErrNotVisible are answers. Any other error means
// Neutron did not answer, and nothing may be concluded from it.
func ExternalNetwork(ctx context.Context, c *gophercloud.ServiceClient, subnetID string) (string, error) {
	subnet, err := subnets.Get(ctx, c, subnetID).Extract()
	if err != nil {
		return "", fmt.Errorf("reading subnet %s: %w", subnetID, err)
	}
	var others []string // the external networks of routers that are not the gateway
	seen := map[string]bool{}
	hidden := false
	for _, owner := range interfaceOwners {
		pages, err := ports.List(c, ports.ListOpts{DeviceOwner: owner, FixedIPs: []ports.FixedIPOpts{{SubnetID: subnetID}}}).AllPages(ctx)
		if err != nil {
			return "", fmt.Errorf("listing the router interfaces of subnet %s: %w", subnetID, err)
		}
		list, err := ports.ExtractPorts(pages)
		if err != nil {
			return "", fmt.Errorf("listing the router interfaces of subnet %s: %w", subnetID, err)
		}
		for _, p := range list {
			// A filter Neutron does not know is ignored, so what matches is checked here.
			address := addressOn(p, subnetID)
			if p.DeviceOwner != owner || address == "" || p.DeviceID == "" || seen[p.DeviceID] {
				continue
			}
			seen[p.DeviceID] = true
			router, err := routers.Get(ctx, c, p.DeviceID).Extract()
			if gophercloud.ResponseCodeIs(err, 404) {
				hidden = true
				continue
			}
			if err != nil {
				return "", fmt.Errorf("reading router %s: %w", p.DeviceID, err)
			}
			network := router.GatewayInfo.NetworkID
			if network == "" {
				continue
			}
			if address == subnet.GatewayIP {
				return network, nil
			}
			others = append(others, network)
		}
	}
	switch {
	case len(others) == 0 && (hidden || len(seen) == 0):
		return "", fmt.Errorf("subnet %s: %w", subnetID, ErrNotVisible)
	case len(others) == 0:
		return "", fmt.Errorf("subnet %s: %w", subnetID, ErrNoGateway)
	}
	for _, n := range others[1:] {
		if n != others[0] {
			return "", fmt.Errorf("subnet %s: %w", subnetID, ErrAmbiguous)
		}
	}
	return others[0], nil
}

func addressOn(p ports.Port, subnetID string) string {
	for _, ip := range p.FixedIPs {
		if ip.SubnetID == subnetID {
			return ip.IPAddress
		}
	}
	return ""
}

// SubnetOf finds the subnet of the address a floating IP is to be bound to: a
// dual-stack port is on two. With no address given it is the port's first IPv4 one,
// which is what Neutron binds then.
func SubnetOf(ctx context.Context, c *gophercloud.ServiceClient, portID, fixedIP string) (string, error) {
	p, err := ports.Get(ctx, c, portID).Extract()
	if err != nil {
		return "", fmt.Errorf("reading port %s: %w", portID, err)
	}
	for _, ip := range p.FixedIPs {
		a, err := netip.ParseAddr(ip.IPAddress)
		if err != nil || !a.Is4() {
			continue
		}
		if fixedIP == "" || ip.IPAddress == fixedIP {
			return ip.SubnetID, nil
		}
	}
	if fixedIP == "" {
		return "", fmt.Errorf("port %s has no IPv4 address", portID)
	}
	return "", fmt.Errorf("port %s has no address %s", portID, fixedIP)
}

// Candidates lists the external networks worth asking for a floating IP for an
// address on this subnet: the one its router leads to, or, where that cannot be
// read, every one the credential sees, of which Neutron refuses those the subnet
// does not reach.
func Candidates(ctx context.Context, c *gophercloud.ServiceClient, subnetID string) ([]string, error) {
	network, err := ExternalNetwork(ctx, c, subnetID)
	if err == nil {
		return []string{network}, nil
	}
	if !errors.Is(err, ErrNotVisible) {
		return nil, err
	}
	yes := true
	pages, err := networks.List(c, external.ListOptsExt{ListOptsBuilder: networks.ListOpts{}, External: &yes}).AllPages(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing external networks: %w", err)
	}
	var list []struct {
		networks.Network
		external.NetworkExternalExt
	}
	if err := networks.ExtractNetworksInto(pages, &list); err != nil {
		return nil, fmt.Errorf("listing external networks: %w", err)
	}
	var ids []string
	for _, n := range list {
		if n.External {
			ids = append(ids, n.ID)
		}
	}
	return ids, nil
}
