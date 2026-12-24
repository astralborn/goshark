# goshark

`goshark` is a small Go command-line packet viewer. It can read a saved pcap
file or capture from a network interface, then print packet summaries.

## Requirements

- Go (see `go.mod`)
- Npcap on Windows, or libpcap on Linux/macOS, for live capture and interface
  listing
- Administrator/root privileges may be needed for live capture

## Usage

List interfaces:

```sh
go run ./cmd/goshark -list
```

Read a pcap file:

```sh
go run ./cmd/goshark -r capture.pcap
```

Try the included UDP sample capture:

```sh
go run ./cmd/goshark -r .\samples\chargen-udp.pcap
```

The sample is Wireshark's [chargen-udp.pcap](https://wiki.wireshark.org/SampleCaptures),
a small capture showing UDP traffic.

Capture from an interface, optionally applying a BPF capture filter and a
protocol display filter:

```sh
go run ./cmd/goshark -i eth0 -f "tcp port 443" -proto tcp
```

Use `-proto tcp`, `-proto udp`, or `-proto icmp` to filter displayed summaries.
The `-f` filter is applied by libpcap/Npcap before packets are decoded.

Run the test suite with:

```sh
go test ./...
```
