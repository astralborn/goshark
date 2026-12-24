package decode

import (
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestSummarizeTCPPacket(t *testing.T) {
	packet := makeTCPPacket(t)

	got := Summarize(packet)
	if got.Protocol != "TCP" {
		t.Errorf("Protocol = %q, want TCP", got.Protocol)
	}
	if got.Source != "192.0.2.1" || got.Destination != "198.51.100.2" {
		t.Errorf("endpoints = %s -> %s, want 192.0.2.1 -> 198.51.100.2", got.Source, got.Destination)
	}
	if got.SourcePort != "12345" || got.DestinationPort != "443" {
		t.Errorf("ports = %s -> %s, want 12345 -> 443", got.SourcePort, got.DestinationPort)
	}
	if got.Length == 0 {
		t.Error("Length = 0, want a non-empty packet")
	}
}

func TestSummarizeICMPPacket(t *testing.T) {
	packet := makeICMPPacket(t)

	got := Summarize(packet)
	if got.Protocol != "ICMPv4" {
		t.Errorf("Protocol = %q, want ICMPv4", got.Protocol)
	}
	if got.Info != "type=8 code=0" {
		t.Errorf("Info = %q, want type=8 code=0", got.Info)
	}
}

func TestMatchesProtocol(t *testing.T) {
	tests := []struct {
		protocol string
		filter   string
		want     bool
	}{
		{"TCP", "tcp", true},
		{"ICMPv4", "icmp", true},
		{"ICMPv6", "ICMP", true},
		{"UDP", "icmp", false},
		{"TCP", "udp", false},
		{"TCP", "", true},
	}
	for _, test := range tests {
		if got := MatchesProtocol(test.protocol, test.filter); got != test.want {
			t.Errorf("MatchesProtocol(%q, %q) = %t, want %t",
				test.protocol, test.filter, got, test.want)
		}
	}
}

func makeTCPPacket(t *testing.T) gopacket.Packet {
	t.Helper()
	buffer := gopacket.NewSerializeBuffer()
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    []byte{192, 0, 2, 1},
		DstIP:    []byte{198, 51, 100, 2},
	}
	tcp := &layers.TCP{
		SrcPort: 12345,
		DstPort: 443,
		SYN:     true,
	}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
	err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	},
		&layers.Ethernet{
			SrcMAC:       []byte{0, 1, 2, 3, 4, 5},
			DstMAC:       []byte{6, 7, 8, 9, 10, 11},
			EthernetType: layers.EthernetTypeIPv4,
		},
		ip,
		tcp,
	)
	if err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func makeICMPPacket(t *testing.T) gopacket.Packet {
	t.Helper()
	buffer := gopacket.NewSerializeBuffer()
	err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	},
		&layers.Ethernet{
			SrcMAC:       []byte{0, 1, 2, 3, 4, 5},
			DstMAC:       []byte{6, 7, 8, 9, 10, 11},
			EthernetType: layers.EthernetTypeIPv4,
		},
		&layers.IPv4{
			Version:  4,
			TTL:      64,
			Protocol: layers.IPProtocolICMPv4,
			SrcIP:    []byte{192, 0, 2, 1},
			DstIP:    []byte{198, 51, 100, 2},
		},
		&layers.ICMPv4{
			TypeCode: layers.CreateICMPv4TypeCode(layers.ICMPv4TypeEchoRequest, 0),
			Id:       1,
			Seq:      1,
		},
	)
	if err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return gopacket.NewPacket(buffer.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}
