package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/pcapgo"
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

func run(args []string, stdout, stderr io.Writer) (result error) {
	flags := flag.NewFlagSet("goshark", flag.ContinueOnError)
	flags.SetOutput(stderr)

	list := flags.Bool("list", false, "List available network interfaces")
	iface := flags.String("i", "", "Capture from a network interface")
	pcapFile := flags.String("r", "", "Read packets from a pcap file")
	outputFile := flags.String("w", "", "Write displayed packets to a pcap file")
	bpfFilter := flags.String("f", "", "Capture filter (BPF), for example: 'tcp port 443'")
	protocolFilter := flags.String("proto", "", "Only show tcp, udp, or icmp packets")
	packetLimit := flags.Int("c", 0, "Stop after printing this many packets (0 means unlimited)")
	showStats := flags.Bool("stats", false, "Print packet and byte totals by protocol")
	flags.Usage = func() {
		fmt.Fprintln(stderr, "Usage: goshark -i <interface> [-f <BPF filter>] [-proto <protocol>] [-c <count>] [-w <output.pcap>] [-stats]")
		fmt.Fprintln(stderr, "       goshark -r <file.pcap> [-f <BPF filter>] [-proto <protocol>] [-c <count>] [-w <output.pcap>] [-stats]")
		fmt.Fprintln(stderr, "       goshark -list")
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	if *packetLimit < 0 {
		return fmt.Errorf("-c must be zero or a positive packet count")
	}
	if *list {
		if *iface != "" || *pcapFile != "" || *outputFile != "" || *bpfFilter != "" || *protocolFilter != "" || *packetLimit != 0 || *showStats {
			return fmt.Errorf("-list cannot be combined with capture options")
		}
		return printInterfaces(stdout)
	}
	if (*iface == "") == (*pcapFile == "") {
		return fmt.Errorf("specify exactly one source with -i or -r")
	}
	if *pcapFile != "" && *outputFile != "" {
		if err := ensureDifferentPaths(*pcapFile, *outputFile); err != nil {
			return err
		}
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

	var writer *pcapgo.Writer
	if *outputFile != "" {
		file, err := os.Create(*outputFile)
		if err != nil {
			return fmt.Errorf("create pcap output: %w", err)
		}
		defer func() {
			if err := file.Close(); err != nil && result == nil {
				result = fmt.Errorf("close pcap output: %w", err)
			}
		}()
		writer = pcapgo.NewWriter(file)
		if err := writer.WriteFileHeader(65535, handle.LinkType()); err != nil {
			return fmt.Errorf("write pcap header: %w", err)
		}
	}

	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	printed := 0
	stats := make(map[string]protocolStats)
	for packet := range packetSource.Packets() {
		summary := decode.Summarize(packet)
		if *protocolFilter != "" && !decode.MatchesProtocol(summary.Protocol, *protocolFilter) {
			continue
		}
		if writer != nil {
			if err := writer.WritePacket(packet.Metadata().CaptureInfo, packet.Data()); err != nil {
				return fmt.Errorf("write captured packet: %w", err)
			}
		}
		if err := printSummary(stdout, summary); err != nil {
			return err
		}
		if *showStats {
			protocolTotal := stats[summary.Protocol]
			protocolTotal.Packets++
			protocolTotal.Bytes += summary.Length
			stats[summary.Protocol] = protocolTotal
		}
		printed++
		if *packetLimit > 0 && printed >= *packetLimit {
			break
		}
	}
	if *showStats {
		return printStatistics(stdout, stats)
	}
	return nil
}

type protocolStats struct {
	Packets int
	Bytes   int
}

func printStatistics(w io.Writer, stats map[string]protocolStats) error {
	if _, err := fmt.Fprintln(w, "Protocol statistics:"); err != nil {
		return err
	}
	protocols := make([]string, 0, len(stats))
	for protocol := range stats {
		protocols = append(protocols, protocol)
	}
	sort.Strings(protocols)
	for _, protocol := range protocols {
		total := stats[protocol]
		if _, err := fmt.Fprintf(w, "%-8s %d packets, %d bytes\n", protocol, total.Packets, total.Bytes); err != nil {
			return err
		}
	}
	return nil
}

func ensureDifferentPaths(input, output string) error {
	inputPath, err := filepath.Abs(input)
	if err != nil {
		return fmt.Errorf("resolve input pcap path: %w", err)
	}
	outputPath, err := filepath.Abs(output)
	if err != nil {
		return fmt.Errorf("resolve output pcap path: %w", err)
	}
	if runtime.GOOS == "windows" {
		if strings.EqualFold(inputPath, outputPath) {
			return fmt.Errorf("input and output pcap paths must be different")
		}
	} else if inputPath == outputPath {
		return fmt.Errorf("input and output pcap paths must be different")
	}

	inputInfo, inputErr := os.Stat(input)
	outputInfo, outputErr := os.Stat(output)
	if inputErr == nil && outputErr == nil && os.SameFile(inputInfo, outputInfo) {
		return fmt.Errorf("input and output pcap paths must be different")
	}
	if outputErr != nil && !os.IsNotExist(outputErr) {
		return fmt.Errorf("inspect output pcap path: %w", outputErr)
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
