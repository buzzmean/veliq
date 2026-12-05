package clientservice

import (
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"

	"github.com/buzzmean/veliq/core/browserproxy"
	"github.com/buzzmean/veliq/core/routing"
)

// Список непосредственно подключённых подсетей включает публично адресованную LAN.
func (c *Controller) refreshQoSLAN() {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		c.qosLAN.Store(nil)
		return
	}
	var prefixes []netip.Prefix
	for _, a := range addresses {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			prefixes = append(prefixes, p)
		}
	}
	c.qosLAN.Store(&prefixes)
}
func (c *Controller) bulkDownload(f routing.Flow) bool {
	if f.Protocol != "tcp" || f.PID == 0 || f.PID == uint32(os.Getpid()) || f.ProcessPath == "" || f.ApplicationID == "" {
		return false
	}
	a := f.Destination.Addr().Unmap()
	if routing.LocalDestination(a) || a.Is4() && !browserproxy.PublicDNSAddress(a) {
		return false
	}
	lan := c.qosLAN.Load()
	if lan == nil {
		return false
	}
	for _, prefix := range *lan {
		if prefix.Contains(a) {
			return false
		}
	}
	switch f.Destination.Port() {
	case 0, 53, 853:
		return false
	}
	if browserproxy.KnownDoHEndpoint(f.OriginDomain, f.Destination) {
		return false
	}
	if n := c.network.Load(); n != nil {
		for _, d := range n.DNS {
			if dnsAddressMatches(d, a) {
				return false
			}
		}
	}
	c.mu.Lock()
	cp := c.ControlPlaneURL
	c.mu.Unlock()
	if u, err := url.Parse(cp); err == nil && u.Hostname() != "" {
		host := u.Hostname()
		if strings.EqualFold(strings.TrimSuffix(f.OriginDomain, "."), host) || host == a.String() {
			return false
		}
	}
	return true
}

func dnsAddressMatches(row string, a netip.Addr) bool {
	if ip, err := netip.ParseAddr(row); err == nil {
		return ip.Unmap() == a
	}
	// InspectNetwork сохраняет строки «индекс:семейство:адреса через запятую».
	_, rest, ok := strings.Cut(row, ":")
	if !ok {
		return false
	}
	_, addresses, ok := strings.Cut(rest, ":")
	if !ok {
		return false
	}
	for entry := range strings.SplitSeq(addresses, ",") {
		if ip, err := netip.ParseAddr(strings.TrimSpace(entry)); err == nil && ip.Unmap() == a {
			return true
		}
	}
	return false
}
