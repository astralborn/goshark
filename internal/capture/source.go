package capture

import (
	"fmt"

	"github.com/google/gopacket/pcap"
)

// Config selects one packet source and an optional capture filter.
type Config struct {
	Interface string
	File      string
	BPFFilter string
}

// Open opens the configured source and applies its optional BPF filter.
func Open(config Config) (*pcap.Handle, error) {
	if (config.Interface == "") == (config.File == "") {
		return nil, fmt.Errorf("specify exactly one of interface or file")
	}

	var (
		handle *pcap.Handle
		err    error
	)
	if config.File != "" {
		handle, err = pcap.OpenOffline(config.File)
	} else {
		handle, err = pcap.OpenLive(config.Interface, 65535, true, pcap.BlockForever)
	}
	if err != nil {
		return nil, fmt.Errorf("open packet source: %w", err)
	}

	if config.BPFFilter != "" {
		if err := handle.SetBPFFilter(config.BPFFilter); err != nil {
			handle.Close()
			return nil, fmt.Errorf("apply capture filter: %w", err)
		}
	}
	return handle, nil
}

// Interfaces returns the network interfaces available for packet capture.
func Interfaces() ([]pcap.Interface, error) {
	interfaces, err := pcap.FindAllDevs()
	if err != nil {
		return nil, fmt.Errorf("find network interfaces: %w", err)
	}
	return interfaces, nil
}
