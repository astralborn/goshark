package capture

import "testing"

func TestOpenRequiresExactlyOneSource(t *testing.T) {
	tests := []struct {
		name   string
		config Config
	}{
		{name: "no source", config: Config{}},
		{name: "both sources", config: Config{Interface: "eth0", File: "capture.pcap"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if handle, err := Open(test.config); err == nil {
				handle.Close()
				t.Fatal("Open() succeeded, want source validation error")
			}
		})
	}
}
