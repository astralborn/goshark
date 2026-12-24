# netscope

*A small Wireshark-style packet analyzer in Go: POC schema and notes*

> **Status:** This is a legacy design note and does not describe the current
> `goshark` implementation. For supported commands and features, see
> [README.md](README.md), and for planned work see [ROADMAP.md](ROADMAP.md).
> Several components below are proposals, not shipped functionality.

netscope was the proposed name for a packet analyzer that captures network
traffic from a live interface or reads a saved .pcap file. A browser interface
was planned on top of the packet data. The schema below records that design.

## 1. Schema

```mermaid
flowchart LR
    source["<b>Source</b><br/>NIC or .pcap file"]
    capture["<b>Capture</b><br/>BPF filter"]
    tree["<b>Packet tree</b><br/>Fields + bytes"]
    filter["<b>Display filter</b><br/>Field conditions"]
    pcap["<b>pcap file</b><br/>Save and reload"]
    decode["<b>Decode</b><br/>Packet list line"]
    terminal["<b>Terminal</b><br/>List, tree, hex dump"]
    web["<b>Web server</b><br/>HTTP + SSE"]
    ui["<b>Browser UI</b><br/>Three panes"]

    source --> capture --> tree --> filter
    source <--> pcap
    capture --> decode --> terminal
    filter --> terminal
    filter --> web --> ui

    classDef built fill:#e1f5ee,stroke:#0f6e56,color:#085041
    classDef planned fill:#f1efe8,stroke:#888780,color:#444441,stroke-dasharray:4 3
    class source,capture,tree,filter,pcap,decode,terminal built
    class web,ui planned
```

**Legend:** solid green = built and tested (stages 1 to 3); dashed grey = planned.

**How to read it.** Capture feeds two parts in parallel: Decode (the one-line list entry) and Packet tree (layers, fields, byte ranges). The display filter reads the packet tree and decides which packets are shown. The terminal prints them today; the web server and browser UI will use the same filtered data later.

## 2. Key terms

- **NIC**: Network interface card: the hardware (or virtual device) that connects a computer to a network. `netscope -list` shows the ones you can capture on.
- **pcap**: A file format for recorded network packets, shared by Wireshark, tcpdump and netscope.
- **BPF filter**: A fast capture-time filter handled by the operating system, such as `udp port 53`. It limits what is captured.
- **Display filter**: Hides packets after decoding, using field names: `tcp.port == 443 && !tcp.flags.syn`. Option `-d`.
- **Packet tree**: The decoded view of one packet: layers, each with named fields and the byte range each field came from.
- **Hex dump**: The raw bytes of a packet shown in hexadecimal next to their text characters.

## 3. Try it

```sh
go run ./cmd/gensample
go run ./cmd/netscope -r sample.pcap
go run ./cmd/netscope -r sample.pcap -n 4 -hl tcp.flags
go run ./cmd/netscope -r sample.pcap -d "tcp.flags.syn && !tcp.flags.ack"
go build -o netscope ./cmd/netscope
sudo ./netscope -i eth0 -f "tcp port 443" -c 20
```

Live capture needs admin rights. Build first and run the binary with sudo; `sudo go run` would compile as root. On Windows: Npcap and an Administrator terminal.

## 4. Notes on each part

| Part | What it does | Status | Code |
|---|---|---|---|
| Source | Where packets come from: a NIC (network interface card, such as the Wi-Fi or Ethernet adapter) for live traffic, or a .pcap file, which is a saved recording of packets. | Built | `internal/capture` |
| Capture | Opens the source and applies an optional BPF filter (for example `tcp port 443`) so only wanted packets are read. | Built | `internal/capture` |
| Decode | Turns each packet into one summary line: time, source, destination, protocol, length, info. | Built | `internal/decode` |
| Packet tree | Builds layers (Ethernet, IP, TCP, UDP, ICMP, ARP, DNS) with named fields such as `ip.src`, each with its exact byte range. Already JSON-ready for a future UI. | Built | `internal/packet` |
| pcap file | Save captured packets with `-w` and reload them later with `-r`. Files also open in real Wireshark. | Built | `cmd/netscope` |
| Terminal | Prints the layer tree and a hex dump of any packet, and highlights the bytes of a chosen field with `-hl`. | Built | `internal/render` |
| Display filter | Hides packets using field names, for example `ip.src == 10.0.0.5 && tcp.port == 443`. Supports and/or/not, ranges, networks (10.0.0.0/8), text `contains`/`matches`. Typos get a suggestion. | Built | `internal/filter` |
| Web server | Go server that streams packet summaries to the browser in batches (Server-Sent Events, no extra library) and sends one packet's tree on request. | Planned | `internal/server` |
| Browser UI | Three panes: packet list (visible rows only), layer tree, hex view. Clicking a field highlights its bytes. | Planned | `web/` |

## 5. Next steps

1. Web server with live streaming of packet summaries and on-demand packet trees.
2. Browser UI with the three panes and click-to-highlight bytes.
3. Conversations: group packets into TCP flows and follow a stream.
4. Statistics: top talkers, protocol breakdown, bandwidth over time.

## 6. Review of the POC

**Verdict.** The terminal half of the POC works and is well tested. The POC is not finished against its own success criteria: the browser part (live packets, smooth scrolling over 100,000 packets, click-to-highlight bytes) is not built yet, so the hardest risk is still unproven.

### 6.1 What is good

- **The design is right.** One packet tree, with every field tied to its exact bytes, feeds the terminal, the filter and the future browser UI.
- **It is tested properly.** Byte ranges are checked against the raw bytes; about 14,000 corrupted or truncated packets do not crash it; deliberately broken code was caught by the tests; the race detector is clean; a live capture on loopback worked.
- **The filter language is friendly.** It checks value types, marks the mistake, and suggests the closest field name.
- **It streams.** Reading uses a small, steady amount of memory.

### 6.2 Measured results

| Test (200,000 synthetic packets, 98 MB, Linux) | Time | Peak memory |
|---|---|---|
| Read and print every packet | 0.8 s | 30 MB |
| Capture filter (BPF) `tcp port 80` | 0.2 s | 27 MB |
| Display filter `tcp.dstport == 80` | 3.8 s | 32 MB |
| Display filter on DNS name text | 3.8 s | 31 MB |
| Full tree and hex dump for every packet | 20.1 s | 30 MB |

Traffic was generated, not real, so treat these as rough guides. The display filter needs about 19 microseconds per packet because it builds a full tree for each one.

### 6.3 Known issues and planned fixes

| # | Issue | Evidence and impact | Planned fix | Status |
|---|---|---|---|---|
| 1 | Browser part unproven | No web server or UI yet, so live view and 100k-packet scrolling are untested. | Build the web server and UI next; test with large captures. | Planned |
| 2 | Display filter is slow at scale | 3.8 s for 200,000 packets would make the browser feel laggy. | Scan in the background with a progress bar; later build only the layers a filter needs. | Planned |
| 3 | Narrow real-world testing | Linux, loopback, root and synthetic traffic only. Windows and macOS untested. | You test on your machine; add Windows and macOS builds to automated tests. | Needs your test |
| 4 | Shallow protocol support | HTTP and TLS are guessed from the first bytes. No TCP stream reassembly. VLAN and IPv6 extension headers show only as names. | Use stream reassembly for Follow Stream; read the TLS server name; add VLAN and IPv6 headers. | Planned |
| 5 | Library risk | Community forks of gopacket exist to keep it from going stale; one removes the C dependency. Upstream's last change was not checked. | Keep all capture code behind `internal/capture` so the library can be swapped. | Planned |
| 6 | Three places per protocol | Summary, packet tree and field registry must all be updated; only tree and registry are checked by a test. | Build the summary line from the packet tree so there is one source. | Planned |
| 7 | Unsafe sudo advice | `sudo go run` compiles the program as root. | Build first, then `sudo ./netscope`, or grant capture rights to the binary on Linux. | Fixed here; README pending |
| 8 | Inaccurate schema | Earlier diagram showed Decode before Packet tree. Both are computed from the captured packet. | Diagram redrawn on page 1. | Fixed here |
| 9 | Smaller items | `-hl` prints color codes even when piped; slow `-v -x` output; no tests for `internal/capture`; `!=` is also true when a field is missing. | Detect terminals; speed up hex output; add capture tests; keep `!=` and document it. | Planned |

### 6.4 Limits and good practice

- Encrypted traffic (HTTPS) shows only metadata such as handshakes, not content, the same limit Wireshark has.
- Capture only on networks you own or have permission to monitor.
