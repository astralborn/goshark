package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/google/gopacket"
	"goshark/internal/capture"
	"goshark/internal/decode"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintln(os.Stderr, "goshark:", err)
			os.Exit(1)
		}
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("goshark", flag.ContinueOnError)
	flags.SetOutput(stderr)

	list := flags.Bool("list", false, "List available network interfaces")
	iface := flags.String("i", "", "Capture from a network interface")
	pcapFile := flags.String("r", "", "Read packets from a pcap file")
	bpfFilter := flags.String("f", "", "Capture filter (BPF), for example: 'tcp port 443'")
	protocolFilter := flags.String("proto", "", "Only show tcp, udp, or icmp packets")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: goshark -i <interface> [-f <BPF filter>] [-proto <protocol>]")
		fmt.Fprintln(stderr, "       goshark -r <file.pcap> [-f <BPF filter>] [-proto <protocol>]")
		fmt.Fprintln(stderr, "       goshark -list")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if *list {
		if *iface != "" || *pcapFile != "" || *bpfFilter != "" || *protocolFilter != "" {
			return fmt.Errorf("-list cannot be combined with capture options")
		}
		return printInterfaces(stdout)
	}
	if (*iface == "") == (*pcapFile == "") {
		return fmt.Errorf("specify exactly one source with -i or -r")
	}

	handle, err := capture.Open(capture.Config{
		Interface: *iface,
		File:      *pcapFile,
		BPFFilter: *bpfFilter,
	})
	if err != nil {
		return err
	}
	defer handle.Close()

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	for packet := range packetSource.Packets() {
		summary := decode.Summarize(packet)
		if *protocolFilter != "" && !decode.MatchesProtocol(summary.Protocol, *protocolFilter) {
			continue
		}
		if err := printSummary(stdout, summary); err != nil {
			return err
		}
	}
	return nil
}

func printInterfaces(w io.Writer) error {
	interfaces, err := capture.Interfaces()
	if err != nil {
		return err
	}
	if len(interfaces) == 0 {
		_, err = fmt.Fprintln(w, "No network interfaces found.")
		return err
	}
	for _, iface := range interfaces {
		if _, err := fmt.Fprintf(w, "%s\t%s\n", iface.Name, iface.Description); err != nil {
			return err
		}
	}
	return nil
}

func printSummary(w io.Writer, summary decode.Summary) error {
	source := formatEndpoint(summary.Source, summary.SourcePort)
	destination := formatEndpoint(summary.Destination, summary.DestinationPort)
	if _, err := fmt.Fprintf(w, "%s  %-8s %-22s -> %-22s %5d bytes",
		summary.Timestamp.Format("15:04:05.000"),
		summary.Protocol,
		source,
		destination,
		summary.Length,
	); err != nil {
		return err
	}
	if summary.Info != "" {
		if _, err := fmt.Fprintf(w, "  %s", summary.Info); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintln(w)
	return err
}

func formatEndpoint(address, port string) string {
	if port == "" {
		return address
	}
	return net.JoinHostPort(address, port)
}
