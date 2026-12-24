package packet

import (
	"fmt"

	"github.com/google/gopacket"
)

// Detail contains a copy of the raw packet bytes and the ranges of its decoded
// layers.
type Detail struct {
	Data   []byte
	Layers []Layer
}

// Layer describes the byte range occupied by one decoded packet layer.
type Layer struct {
	Name   string
	Offset int
	Length int
}

// FromPacket builds byte-range details for each layer in packet.
func FromPacket(packet gopacket.Packet) (Detail, error) {
	if packet == nil {
		return Detail{}, fmt.Errorf("packet is nil")
	}

	data := append([]byte(nil), packet.Data()...)
	detail := Detail{Data: data}
	offset := 0
	for _, layer := range packet.Layers() {
		length := len(layer.LayerContents())
		if offset+length > len(data) {
			return Detail{}, fmt.Errorf("decoded layer %q exceeds packet data", layer.LayerType())
		}
		detail.Layers = append(detail.Layers, Layer{
			Name:   layer.LayerType().String(),
			Offset: offset,
			Length: length,
		})
		offset += length
	}
	return detail, nil
}
