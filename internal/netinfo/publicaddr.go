package netinfo

import (
	"net"
	"strings"
)

// Fallback to 4433 so theres always something usable
func ListenPort(listenAddr string) string {
	if _, port, err := net.SplitHostPort(listenAddr); err == nil && port != "" {
		return port
	}

	return "4433"
}

func AdvertisedHost(advertise, listenAddr string) string {
	port := ListenPort(listenAddr)

	if advertise == "" {
		return ""
	}

	// Use advertise when it already has a host and port
	if host, advertisePort, err := net.SplitHostPort(advertise); err == nil && host != "" && advertisePort != "" {
		return advertise
	}

	// CODE FROM Claude AI -----
	host := strings.TrimSuffix(strings.TrimPrefix(advertise, "["), "]")
	return net.JoinHostPort(host, port)
	// ----- CODE FROM Claude AI
}
