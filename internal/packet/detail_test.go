package packet

import (
	"bytes"
	"testing"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
)

func TestFromPacketBuildsLayerByteRanges(t *testing.T) {
	data := makeTCPFrame(t)
	decoded := gopacket.NewPacket(data, layers.LayerTypeEthernet, gopacket.Default)

	detail, err := FromPacket(decoded)
	if err != nil {
		t.Fatalf("FromPacket() error = %v", err)
	}
	if !bytes.Equal(detail.Data, data) {
		t.Fatalf("Detail.Data = %x, want %x", detail.Data, data)
	}

	want := []Layer{
		{Name: "Ethernet", Offset: 0, Length: 14},
		{Name: "IPv4", Offset: 14, Length: 20},
		{Name: "TCP", Offset: 34, Length: 20},
	}
	if len(detail.Layers) != len(want) {
		t.Fatalf("got %d layers, want %d: %+v", len(detail.Layers), len(want), detail.Layers)
	}
	for i, layer := range want {
		if detail.Layers[i] != layer {
			t.Errorf("layer %d = %+v, want %+v", i, detail.Layers[i], layer)
		}
		if got := detail.Data[detail.Layers[i].Offset : detail.Layers[i].Offset+detail.Layers[i].Length]; !bytes.Equal(got, decoded.Layers()[i].LayerContents()) {
			t.Errorf("layer %d bytes = %x, want %x", i, got, decoded.Layers()[i].LayerContents())
		}
	}

	data[0] ^= 0xff
	if bytes.Equal(detail.Data, data) {
		t.Error("Detail.Data aliases the packet's raw bytes")
	}
}

func TestFromPacketHandlesTruncatedPacket(t *testing.T) {
	decoded := gopacket.NewPacket([]byte{1, 2, 3}, layers.LayerTypeEthernet, gopacket.Default)

	detail, err := FromPacket(decoded)
	if err != nil {
		t.Fatalf("FromPacket() error = %v", err)
	}
	for _, layer := range detail.Layers {
		if layer.Offset < 0 || layer.Length < 0 || layer.Offset+layer.Length > len(detail.Data) {
			t.Errorf("layer range %+v is outside %d packet bytes", layer, len(detail.Data))
		}
	}
}

func TestFromPacketRejectsNil(t *testing.T) {
	if _, err := FromPacket(nil); err == nil {
		t.Fatal("FromPacket(nil) succeeded, want error")
	}
}

func makeTCPFrame(t *testing.T) []byte {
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
	if err := gopacket.SerializeLayers(buffer, gopacket.SerializeOptions{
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
	); err != nil {
		t.Fatalf("SerializeLayers: %v", err)
	}
	return buffer.Bytes()
}
