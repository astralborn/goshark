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
protocol display filter. Use `-c` to stop after a set number of displayed
packets (`0`, the default, means no limit). Add `-w` to save those displayed
packets to a pcap file, and `-stats` to print packet and byte totals by
protocol:

```sh
go run ./cmd/goshark -i eth0 -f "tcp port 443" -proto tcp -c 20 -w capture.pcap -stats
```

Use `-proto tcp`, `-proto udp`, or `-proto icmp` to filter displayed summaries.
The `-f` filter is applied by libpcap/Npcap before packets are decoded.
Without `-proto`, `-w` saves every packet that passes the capture filter. You
can also use `-w` with `-r` to save a filtered copy of an existing capture.
Statistics include only packets that pass the protocol filter and packet
limit. For live captures, use `-c` to stop the capture and print final totals.

Run the test suite with:

```sh
go test ./...
```

See [ROADMAP.md](ROADMAP.md) for the current feature status and planned work.
