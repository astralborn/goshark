package decode

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

// Summary contains the fields displayed for one packet.
type Summary struct {
	Timestamp       time.Time
	Protocol        string
	Source          string
	Destination     string
	SourcePort      string
	DestinationPort string
	Length          int
	Info            string
}

// Summarize extracts the timestamp, endpoints, protocol, and length of a packet.
func Summarize(packet gopacket.Packet) Summary {
	summary := Summary{
		Timestamp:   packet.Metadata().Timestamp,
		Protocol:    "Unknown",
		Source:      "N/A",
		Destination: "N/A",
		Length:      len(packet.Data()),
	}

	if network := packet.NetworkLayer(); network != nil {
		summary.Protocol = network.LayerType().String()
		summary.Source = network.NetworkFlow().Src().String()
		summary.Destination = network.NetworkFlow().Dst().String()
	}
	if layer := packet.Layer(layers.LayerTypeICMPv4); layer != nil {
		summary.Protocol = layers.LayerTypeICMPv4.String()
		if icmp, ok := layer.(*layers.ICMPv4); ok {
			summary.Info = fmt.Sprintf("type=%d code=%d", icmp.TypeCode.Type(), icmp.TypeCode.Code())
		}
	}
	if layer := packet.Layer(layers.LayerTypeICMPv6); layer != nil {
		summary.Protocol = layers.LayerTypeICMPv6.String()
		if icmp, ok := layer.(*layers.ICMPv6); ok {
			summary.Info = fmt.Sprintf("type=%d code=%d", icmp.TypeCode.Type(), icmp.TypeCode.Code())
		}
	}
	if transport := packet.TransportLayer(); transport != nil {
		summary.Protocol = transport.LayerType().String()
		flow := transport.TransportFlow()
		switch transport.LayerType() {
		case layers.LayerTypeTCP, layers.LayerTypeUDP:
			summary.SourcePort = flow.Src().String()
			summary.DestinationPort = flow.Dst().String()
		}
	}
	return summary
}

// MatchesProtocol reports whether protocol matches a protocol name or alias.
func MatchesProtocol(protocol, filter string) bool {
	if filter == "" {
		return true
	}
	if strings.EqualFold(protocol, filter) {
		return true
	}
	return strings.EqualFold(filter, "icmp") &&
		(strings.EqualFold(protocol, "ICMPv4") || strings.EqualFold(protocol, "ICMPv6"))
}
