package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

func TestRunReadsPCAPAndFiltersProtocol(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "packets.pcap")
	writeTestPCAP(t, filename)

	var output, errors bytes.Buffer
	if err := run([]string{"-r", filename, "-proto", "tcp"}, &output, &errors); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	if !strings.Contains(output.String(), "TCP") {
		t.Fatalf("output %q does not contain the TCP summary", output.String())
	}
	if strings.Contains(output.String(), "UDP") {
		t.Fatalf("output %q unexpectedly contains a UDP summary", output.String())
	}
}

func writeTestPCAP(t *testing.T, filename string) {
	t.Helper()
	file, err := os.Create(filename)
	if err != nil {
		t.Fatalf("Create pcap: %v", err)
	}
	defer file.Close()

	writer := pcapgo.NewWriter(file)
	if err := writer.WriteFileHeader(65535, layers.LinkTypeEthernet); err != nil {
		t.Fatalf("WriteFileHeader: %v", err)
	}
	packets := [][]byte{makeTestTCPFrame(t), makeTestUDPFrame(t)}
	for index, packet := range packets {
		captureInfo := gopacket.CaptureInfo{
			Timestamp:     time.Date(2026, time.January, 2, 3, 4+index, 5, 0, time.UTC),
			CaptureLength: len(packet),
			Length:        len(packet),
		}
		if err := writer.WritePacket(captureInfo, packet); err != nil {
			t.Fatalf("WritePacket: %v", err)
		}
	}
}

func makeTestTCPFrame(t *testing.T) []byte {
	t.Helper()
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolTCP,
		SrcIP:    []byte{192, 0, 2, 1},
		DstIP:    []byte{198, 51, 100, 2},
	}
	tcp := &layers.TCP{SrcPort: 12345, DstPort: 443, SYN: true}
	if err := tcp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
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
		ip,
		tcp,
	)
	if err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return buffer.Bytes()
}

func makeTestUDPFrame(t *testing.T) []byte {
	t.Helper()
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    []byte{192, 0, 2, 1},
		DstIP:    []byte{198, 51, 100, 2},
	}
	udp := &layers.UDP{SrcPort: 53000, DstPort: 53}
	if err := udp.SetNetworkLayerForChecksum(ip); err != nil {
		t.Fatalf("SetNetworkLayerForChecksum: %v", err)
	}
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
		ip,
		udp,
	)
	if err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return buffer.Bytes()
}
