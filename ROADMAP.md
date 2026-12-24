# Goshark roadmap

Goshark should make it easy to inspect saved captures and live traffic. Keep the
CLI useful on its own and add only the browser features that make packet
inspection clearer.

## Available now

- Read a pcap file or capture from a network interface.
- Apply a BPF capture filter and a simple TCP, UDP, or ICMP display filter.
- Print packet summaries, stop after a packet count, and save accepted packets
  to a pcap file.
- Print packet and byte totals by protocol.
- List capture interfaces.

The internal `packet` package can copy a packet's bytes and record decoded
layer ranges. It is not yet shown to users.

## Next: inspect a saved capture in a browser

1. Add a local HTTP server for a pcap file. Stream packet summaries and serve
   one packet's detail by its ID.
2. Add a small browser view with a packet list, decoded layers, and hex bytes.
   Selecting a layer should highlight its byte range.
3. Keep packet storage bounded and test with large captures. Then add live
   capture and a clear way to stop it.

Start with saved files so the server and browser can be tested reliably without
network permissions.

## Later, if useful

- Filters on packet fields, such as source IP or destination port.
- TCP conversation following.
- More detailed VLAN and IPv6 decoding.

## Keep the first version simple

- Bind the browser server to the local machine; remote access is out of scope.
- Reuse the existing capture and decode code.
- Do not add a database, accounts, plugins, or a complex filter language unless
  real use shows they are needed.
