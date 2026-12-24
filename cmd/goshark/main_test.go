package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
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

func TestRunLimitsPrintedPackets(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "packets.pcap")
	writeTestPCAP(t, filename)

	var output, errors bytes.Buffer
	if err := run([]string{"-r", filename, "-c", "1"}, &output, &errors); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	lines := strings.Split(strings.TrimSpace(output.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("printed %d summaries, want 1; output: %q", len(lines), output.String())
	}
	if !strings.Contains(lines[0], "TCP") {
		t.Errorf("first summary = %q, want TCP packet", lines[0])
	}
}

func TestRunPrintsProtocolStatistics(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "packets.pcap")
	writeTestPCAP(t, filename)

	var output, errors bytes.Buffer
	if err := run([]string{"-r", filename, "-stats"}, &output, &errors); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	want := []string{
		"Protocol statistics:",
		"TCP      1 packets, " + strconv.Itoa(len(makeTestTCPFrame(t))) + " bytes",
		"UDP      1 packets, " + strconv.Itoa(len(makeTestUDPFrame(t))) + " bytes",
	}
	start := strings.Index(output.String(), "Protocol statistics:")
	if start < 0 {
		t.Fatalf("output %q does not contain protocol statistics", output.String())
	}
	statistics := output.String()[start:]
	if got, want := statistics, strings.Join(want, "\n")+"\n"; got != want {
		t.Errorf("statistics = %q, want %q", got, want)
	}
}

func TestRunStatisticsHonorProtocolFilterAndPacketLimit(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "packets.pcap")
	writeTestPCAP(t, filename)

	var output, errors bytes.Buffer
	if err := run([]string{"-r", filename, "-proto", "udp", "-c", "1", "-stats"}, &output, &errors); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	if !strings.Contains(output.String(), "UDP      1 packets, "+strconv.Itoa(len(makeTestUDPFrame(t)))+" bytes") {
		t.Errorf("output %q does not contain UDP statistics", output.String())
	}
	if strings.Contains(output.String(), "TCP      ") {
		t.Errorf("output %q unexpectedly contains TCP statistics", output.String())
	}
}

func TestRunWritesProtocolFilteredPacketsToPCAP(t *testing.T) {
	input := filepath.Join(t.TempDir(), "input.pcap")
	output := filepath.Join(t.TempDir(), "output.pcap")
	writeTestPCAP(t, input)

	var summaries, errors bytes.Buffer
	if err := run([]string{"-r", input, "-proto", "tcp", "-w", output}, &summaries, &errors); err != nil {
		t.Fatalf("run() error = %v", err)
	}
	if strings.Contains(summaries.String(), "UDP") {
		t.Fatalf("summaries %q unexpectedly contain UDP", summaries.String())
	}
	if got := countPCAPPackets(t, output); got != 1 {
		t.Errorf("saved packet count = %d, want 1", got)
	}
}

func TestRunRejectsSameInputAndOutputPCAP(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "packets.pcap")
	writeTestPCAP(t, filename)
	infoBefore, err := os.Stat(filename)
	if err != nil {
		t.Fatalf("Stat input pcap: %v", err)
	}

	var output, errors bytes.Buffer
	err = run([]string{"-r", filename, "-w", filename}, &output, &errors)
	if err == nil || !strings.Contains(err.Error(), "input and output pcap paths must be different") {
		t.Fatalf("run() error = %v, want same-path validation error", err)
	}

	infoAfter, err := os.Stat(filename)
	if err != nil {
		t.Fatalf("Stat input pcap after run: %v", err)
	}
	if infoAfter.Size() != infoBefore.Size() {
		t.Errorf("input pcap size changed from %d to %d", infoBefore.Size(), infoAfter.Size())
	}
}

func TestRunRejectsNegativePacketLimit(t *testing.T) {
	var output, errors bytes.Buffer
	err := run([]string{"-r", "capture.pcap", "-c", "-1"}, &output, &errors)
	if err == nil || !strings.Contains(err.Error(), "-c must be zero or a positive packet count") {
		t.Fatalf("run() error = %v, want negative packet limit error", err)
	}
}

func countPCAPPackets(t *testing.T, filename string) int {
	t.Helper()
	file, err := os.Open(filename)
	if err != nil {
		t.Fatalf("Open pcap: %v", err)
	}
	defer file.Close()

	reader, err := pcapgo.NewReader(file)
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	count := 0
	for {
		_, _, err := reader.ReadPacketData()
		if err == io.EOF {
			return count
		}
		if err != nil {
			t.Fatalf("ReadPacketData: %v", err)
		}
		count++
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
