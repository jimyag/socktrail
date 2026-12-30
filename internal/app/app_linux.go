package app

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	_ "github.com/jimmicro/version"
	"golang.org/x/sys/unix"

	"github.com/jimyag/socktrail/internal/appproto"
	"github.com/jimyag/socktrail/internal/capture"
	"github.com/jimyag/socktrail/internal/conntrack"
	"github.com/jimyag/socktrail/internal/domain"
	"github.com/jimyag/socktrail/internal/dropprobe"
	"github.com/jimyag/socktrail/internal/geoip"
	"github.com/jimyag/socktrail/internal/probe"
	"github.com/jimyag/socktrail/internal/quicinitial"
	"github.com/jimyag/socktrail/internal/sockstream"
	"github.com/jimyag/socktrail/internal/tlsprobe"
)

type flowKey struct {
	A, B      netip.AddrPort
	EtherType uint16 // Non-zero for frames without an IP header.
	ICMPID    uint16
	Protocol  uint8
	ICMPType  uint8
	ICMPCode  uint8
	ICMPEcho  bool
}

func keyFor(a, b netip.AddrPort, protocol uint8) flowKey {
	if a.Compare(b) > 0 {
		a, b = b, a
	}
	return flowKey{A: a, B: b, Protocol: protocol}
}

func packetKey(p *capture.Packet) flowKey {
	key := keyFor(p.Source, p.Destination, p.Protocol)
	key.EtherType = p.EtherType
	if p.EtherType == 0 && (p.Protocol == 1 || p.Protocol == 58) {
		if p.ICMPHasEcho {
			// Requests and replies of one ping session share a flow.
			key.ICMPID, key.ICMPEcho = p.ICMPID, true
		} else {
			key.ICMPType, key.ICMPCode = p.ICMPType, p.ICMPCode
		}
	}
	return key
}

type participant struct {
	PID     int
	StartNS uint64
	Name    string
}

type processID struct {
	PID     int
	StartNS uint64
}

func (p participant) id() processID { return processID{PID: p.PID, StartNS: p.StartNS} }

type (
	ioBytes   struct{ RX, TX uint64 }
	processIO struct {
		Name string
		ioBytes
	}
)

type pendingIOSample struct {
	Process   processID
	Operation string
	Bytes     uint64
	Seen      time.Time
}

const maxPendingIOSamples = 4096

// appRetryPackets spaces application protocol detection on a flow that
// none of its first packets identified.
const appRetryPackets = 32

type roles struct {
	Client, Server participant
	AOwner, BOwner participant // UDP ownership follows endpoints, not send/recv direction.
}

func (r roles) owner(endpoint netip.AddrPort, key flowKey) participant {
	if endpoint == key.A {
		return r.AOwner
	}
	if endpoint == key.B {
		return r.BOwner
	}
	return participant{}
}

type wildcardKey struct {
	Remote    netip.AddrPort
	LocalPort uint16
	Protocol  uint8
	Role      string
}

type flowEnd uint8

const (
	flowOngoing flowEnd = iota
	flowFin
	flowReset
	flowFailed
	flowIdle
	flowEvicted
)

func (e flowEnd) String() string {
	switch e {
	case flowFin:
		return "fin"
	case flowReset:
		return "reset"
	case flowFailed:
		return "failed"
	case flowIdle:
		return "idle"
	case flowEvicted:
		return "evicted"
	default:
		return ""
	}
}

func mergeParticipant(old, next participant) participant {
	if old.PID == 0 || old.id() == next.id() {
		return next
	}
	return participant{PID: -1, Name: "ambiguous"}
}

type flow struct {
	Key              flowKey
	Initiator        netip.AddrPort
	Target           netip.AddrPort
	Direction        string
	First, Last      time.Time
	RX, TX           uint64
	Packets          uint64
	Client, Server   participant
	IO               map[processID]ioBytes
	TruncatedPackets uint64
	Domain           *domain.Stream // Strongest of the evidence below; see chooseDomain.
	WireDomain       *domain.Stream // TCP client stream: HTTP, TLS or proxy tunnel.
	WireClient       netip.AddrPort // Endpoint whose bytes WireDomain parses.
	Interfaces       interfaceSet   // Capture interfaces that observed this flow.
	SocketDomain     *domain.Stream // The same client bytes read at the socket layer.
	QUICDomain       *domain.Stream
	ProcessDomain    *domain.Stream
	DNSDomain        *domain.Stream
	TLSActors        map[processID]participant
	QUIC             *quicinitial.Tracker
	ICMP             *icmpState // ICMP flows only; allocated with their first message, as are the next.
	ICMPError        string     // Latest ICMP error that quoted this flow's packets.
	ARP              *arpState
	DNS              *dnsState  // DNS, mDNS and LLMNR flows.
	SSH              *[2]string // SSH identification strings of the initiator and the target.
	AppProtocol      string
	AppSource        string
	Health           tcpHealth
	Drops            *dropStats
	SYNSeq           uint32
	TCPState         string
	ClientWildcard   *wildcardKey
	ServerWildcard   *wildcardKey
	NAT              *natEntry // Set when a NAT rewrote the connection's tuple.
	Preexisting      bool      // Open before capture began, so its handshake was never visible.
	DomainConflict   bool
	SYNSeen          bool
	SynAck           bool // The target answered the SYN; an RST before it refused the attempt.
	FinA, FinB       bool
	Closed           bool
	End              flowEnd
	// ioActors folds the IO map's keys, never its counters, so change detection
	// can tell whether a different process joined or left without walking the
	// map again every tick. mergeObservedFlow fills it while it already visits
	// each member's IO.
	ioActors uint64
}

type collector struct {
	flows           map[flowKey]*flow
	dns             *domain.DNSCache // Shared by all interfaces: answers on lo name flows elsewhere.
	nat             *natTable        // Shared by all interfaces: a gateway's LAN and WAN flows are one connection.
	pendingTLS      map[flowKey]pendingTLSEvent
	pendingSocket   map[flowKey]pendingSocket
	fragments       map[fragmentKey]fragmentHeader
	echoOwners      map[echoKey]echoOwner
	attempts        map[netip.Addr]*attemptSummary // Inbound attempts without a connection, per source.
	retired         []*flow
	roles           map[flowKey]roles
	wildcards       map[wildcardKey]participant
	roleSeen        map[flowKey]time.Time
	wildcardSeen    map[wildcardKey]time.Time
	maxFlows        int
	evictionBlocked bool // No candidates; retry when an observation makes a flow disposable.
	filterPort      uint16
	loopback        bool
	interfaceIndex  int // Its position in captureInterfaces.
	netns           uint64
	debugPID        bool
	pidIO           map[processID]processIO
	rxBytes         uint64
	txBytes         uint64
	pidSeen         map[processID]time.Time
	expiredPIDIO    ioBytes
	expiredPIDCount uint64
	pendingIO       map[flowKey][]pendingIOSample
	pendingTCP      map[flowKey]pendingTCPState
	pendingIOCount  int
	ioUnmatched     uint64
	ioUnindexed     ioBytes
	packets         uint64
	bytes           uint64
	droppedFlow     uint64
	droppedRole     uint64
	truncated       uint64
	kernelReceived  uint64
	kernelDropped   uint64
	expiredFlows    uint64
	expiredRX       uint64
	expiredTX       uint64
	expiredDomainRX uint64
	expiredDomainTX uint64
	unindexedRX     uint64
	unindexedTX     uint64
}

type pendingTLSEvent struct {
	event tlsprobe.Event
	seen  time.Time
}

type pendingTCPState struct {
	health tcpHealth
	seen   time.Time
}

type interfaceFlags []string

func (f *interfaceFlags) String() string { return strings.Join(*f, ",") }

func (f *interfaceFlags) Set(value string) error {
	for name := range strings.SplitSeq(value, ",") {
		name = strings.TrimSpace(name)
		if name == "" {
			return fmt.Errorf("empty interface name")
		}
		if slices.Contains(*f, name) {
			return fmt.Errorf("duplicate interface %q", name)
		}
		*f = append(*f, name)
	}
	return nil
}

func (c *collector) acceptPort(a, b netip.AddrPort) bool {
	return c.filterPort == 0 || a.Port() == c.filterPort || b.Port() == c.filterPort
}

type fragmentKey struct {
	source, destination netip.Addr
	protocol            uint8
	id                  uint32
}

// fragmentHeader holds what only the first fragment of a datagram carries:
// the ports, or the ICMP fields that key an ICMP flow.
type fragmentHeader struct {
	source, destination uint16
	hasPorts            bool
	icmpType, icmpCode  uint8
	icmpID              uint16
	icmpEcho            bool
	seen                time.Time
}

const (
	maxFragments = 4096
	fragmentTTL  = 30 * time.Second
)

// joinFragment gives a later IP fragment the header fields its first fragment
// carried, so every fragment of a datagram counts toward the same flow.
func (c *collector) joinFragment(p *capture.Packet) {
	if !p.Fragmented {
		return
	}
	key := fragmentKey{p.Source.Addr(), p.Destination.Addr(), p.Protocol, p.FragmentID}
	if p.FragmentOffset == 0 {
		if (p.HasPorts || p.Protocol == 1 || p.Protocol == 58) && len(c.fragments) < maxFragments {
			if c.fragments == nil {
				c.fragments = make(map[fragmentKey]fragmentHeader)
			}
			c.fragments[key] = fragmentHeader{p.Source.Port(), p.Destination.Port(), p.HasPorts, p.ICMPType, p.ICMPCode, p.ICMPID, p.ICMPHasEcho, time.Now()}
		}
		return
	}
	if h, ok := c.fragments[key]; ok {
		p.Source = netip.AddrPortFrom(p.Source.Addr(), h.source)
		p.Destination = netip.AddrPortFrom(p.Destination.Addr(), h.destination)
		p.HasPorts = h.hasPorts
		p.ICMPType, p.ICMPCode, p.ICMPID, p.ICMPHasEcho = h.icmpType, h.icmpCode, h.icmpID, h.icmpEcho
	}
}

func (c *collector) packet(p capture.Packet) { c.packetAt(p, time.Now()) }

// packetAt takes the time from the caller: the capture loop reads the clock
// once per ring block, not once per packet, which a profile showed to be the
// largest single cost of a steady flow's packet.
func (c *collector) packetAt(p capture.Packet, now time.Time) {
	c.joinFragment(&p)
	var dnsAddresses []domain.DNSAnswer
	if port := p.Source.Port(); port == 53 || port == 5353 || port == 5355 {
		msg := p.Payload
		if p.Protocol == 6 {
			if len(msg) < 2 || int(binary.BigEndian.Uint16(msg)) != len(msg)-2 {
				msg = nil
			} else {
				msg = msg[2:]
			}
		}
		if len(msg) >= 12 {
			name, addrs := domain.DNSAnswerRecords(msg)
			dnsAddresses = addrs
			if c.dns != nil && port == 53 {
				// Name hints also serve flows on other interfaces and ports.
				c.dns.ObserveRecords(name, addrs, now)
			}
		}
	}
	if !c.acceptPort(p.Source, p.Destination) {
		return
	}
	c.packets++
	c.bytes += uint64(p.IPBytes)
	if p.Outgoing {
		c.txBytes += uint64(p.IPBytes)
	} else {
		c.rxBytes += uint64(p.IPBytes)
	}
	key := packetKey(&p)
	f := c.flows[key]
	priorGeneration := f != nil && p.Protocol == 6 && p.SYN && !p.ACK && (!f.SYNSeen || f.SYNSeq != p.TCPSeq)
	if priorGeneration {
		c.flushPendingKey(key)
		c.retired = append(c.retired, f)
		delete(c.flows, key)
		f = nil
	}
	if f == nil {
		if len(c.flows)+len(c.retired) >= c.maxFlows {
			c.evict(now)
		}
		if len(c.flows)+len(c.retired) >= c.maxFlows {
			c.droppedFlow++
			if p.Outgoing {
				c.unindexedTX += uint64(p.IPBytes)
			} else {
				c.unindexedRX += uint64(p.IPBytes)
			}
			return
		}
		f = &flow{Key: key, Direction: "unknown", First: now}
		f.Interfaces.add(c.interfaceIndex)
		if p.Protocol == 6 {
			f.TCPState = "midstream"
		}
		// A role recorded before an inbound SYN belongs to an older connection
		// on the same tuple, unless no older flow existed and the role is
		// fresh: then the accept event was read before the packets behind it.
		inboundSYN := p.Protocol == 6 && p.SYN && !p.ACK && !p.Outgoing
		if r, ok := c.roles[key]; ok && (!inboundSYN || !priorGeneration && now.Sub(c.roleSeen[key]) < 2*time.Second) {
			if p.Protocol == 17 {
				f.Client, f.Server = r.owner(p.Source, key), r.owner(p.Destination, key)
			} else {
				f.Client, f.Server = r.Client, r.Server
			}
		}
		c.flows[key] = f
		if pending, ok := c.pendingTCP[key]; ok {
			if now.Sub(pending.seen) <= 2*time.Second {
				f.Health.Kernel = pending.health.Kernel
			}
			delete(c.pendingTCP, key)
		}
		if p.Protocol == 17 || p.Protocol == 6 && p.SYN && !p.ACK {
			c.attachPendingIO(key, f)
		}
		c.natFlow(f, p.Protocol, p.Source, p.Destination)
	}
	f.Last = now
	f.Health.observe(p, c.loopback)
	f.Packets++
	if p.Outgoing {
		f.TX += uint64(p.IPBytes)
	} else {
		f.RX += uint64(p.IPBytes)
	}
	if p.Truncated {
		f.TruncatedPackets++
		c.truncated++
	}
	if p.Protocol == 6 && p.SYN && !p.ACK {
		f.SYNSeen, f.SYNSeq = true, p.TCPSeq
		f.TCPState = "syn"
		f.Initiator, f.Target = p.Source, p.Destination
		if f.WireDomain == nil {
			f.WireDomain, f.WireClient = domain.New(p.TCPSeq+1), p.Source
		}
		if c.loopback {
			f.Direction = "local"
		} else if p.Outgoing {
			f.Direction = "outbound"
		} else {
			f.Direction = "inbound"
		}
	} else if p.Protocol != 6 && !f.Initiator.IsValid() && p.Source.IsValid() {
		// Connectionless protocols have no established initiator. These are the
		// endpoints and interface direction of the first observed datagram.
		f.Initiator, f.Target = p.Source, p.Destination
		if c.loopback {
			f.Direction = "local"
		} else if p.Outgoing {
			f.Direction = "first-packet-out"
		} else {
			f.Direction = "first-packet-in"
		}
	}
	switch {
	case p.EtherType == 0x0806:
		if f.ARP == nil {
			f.ARP = new(arpState)
		}
		f.ARP.observe(p)
	case p.EtherType == 0 && (p.Protocol == 1 || p.Protocol == 58) && p.FragmentOffset == 0:
		c.icmp(f, p) // A later fragment adds bytes, not another message.
	}
	if p.Protocol == 6 && p.SYN && p.ACK && p.Source == f.Target {
		f.SynAck = true
	}
	if p.Protocol == 6 && p.ACK && f.SYNSeen && f.TCPState == "syn" {
		f.TCPState = "established"
	}
	if p.Protocol == 6 && f.WireDomain == nil && domain.StartsClientMessage(p.Payload) {
		// The SYN was not captured: capture began mid-handshake or the SYN
		// crossed another interface. A ClientHello or request line still
		// marks the client and the start of its stream.
		f.WireDomain, f.WireClient = domain.New(p.TCPSeq), p.Source
		if !f.Initiator.IsValid() {
			f.Initiator, f.Target, f.Direction = p.Source, p.Destination, c.direction(p)
		}
	}
	if p.Protocol == 6 && f.WireDomain != nil {
		seq := p.TCPSeq
		if p.SYN {
			seq++
		}
		if p.Source == f.WireClient {
			f.WireDomain.AddSegment(seq, p.Payload, p.PayloadLen)
		} else {
			f.WireDomain.AddServer(seq, p.Payload, p.PayloadLen)
		}
		f.WireDomain.Alert(p.Payload, p.Source != f.WireClient)
	}
	// A flow that stays unrecognized, such as a bulk transfer, is retried on
	// every 32nd packet after its first 32: often enough to catch a request
	// on a connection captured midway, without a full detection per packet.
	if f.AppProtocol == "" && len(p.Payload) > 0 && (f.Packets <= appRetryPackets || f.Packets%appRetryPackets == 0) {
		var observed appproto.Detection
		if p.Protocol == 6 {
			observed = appproto.TCP(p.Payload, p.Source.Port(), p.Destination.Port())
		} else if p.Protocol == 17 {
			observed = appproto.UDP(p.Payload, p.Source.Port(), p.Destination.Port())
		}
		f.AppProtocol, f.AppSource = observed.Name, observed.Source
	}
	if len(p.Payload) > 0 {
		switch f.AppProtocol {
		case "DNS", "mDNS", "LLMNR":
			if f.DNS == nil {
				f.DNS = new(dnsState)
			}
			f.DNS.observe(p, dnsAddresses)
		case "SSH":
			f.sshBanner(p)
		}
	}
	if p.Protocol == 17 && f.AppProtocol == "QUIC" && len(p.Payload) > 0 {
		if f.QUIC == nil {
			f.QUIC = new(quicinitial.Tracker)
			f.QUICDomain = domain.NewUnknownQUIC("")
		}
		if p.Truncated || p.PayloadTruncated {
			f.QUIC.Fail("QUIC packet capture truncated")
		}
		hello, clientInitial, err := f.QUIC.Add(p.Payload, p.CapturedAt)
		if clientInitial {
			f.Initiator, f.Target = p.Source, p.Destination
			if c.loopback {
				f.Direction = "local"
			} else if p.Outgoing {
				f.Direction = "outbound"
			} else {
				f.Direction = "inbound"
			}
		}
		if err != nil {
			f.QUICDomain = domain.NewUnknownQUIC(err.Error())
		} else if hello != nil {
			if f.QUICDomain, err = domain.NewQUICClientHello(hello); err != nil {
				f.QUICDomain = domain.NewUnknownQUIC(err.Error())
			}
			f.AppSource = "authenticated QUIC Initial ClientHello"
		}
		if f.QUIC.Failure() != "" && f.QUICDomain.Evidence().ParseError == "" {
			f.QUICDomain = domain.NewUnknownQUIC(f.QUIC.Failure())
		}
	}
	if f.WireDomain != nil {
		proxyVia, via := f.WireDomain.ProxyVia(), ""
		if proxyVia != "" {
			via = " via " + proxyVia
		}
		switch f.WireDomain.Kind() {
		case "http":
			f.AppProtocol, f.AppSource = "HTTP", "HTTP request header"+via
		case "http2":
			f.AppProtocol, f.AppSource = "HTTP/2", "HTTP/2 HEADERS"+via
			if f.WireDomain.GRPC() {
				f.AppProtocol = "gRPC"
			}
		case "tls":
			f.AppProtocol, f.AppSource = "TLS", "ClientHello"+via
		case "proxy":
			f.AppProtocol, f.AppSource = proxyVia, "proxy request"
			if proxyVia == "CONNECT" {
				f.AppProtocol = "HTTP CONNECT"
			}
		}
	}
	pendingKey := key
	if p.Protocol == 17 && p.Outgoing && len(c.pendingSocket) > 0 {
		if _, exact := c.pendingSocket[key]; !exact {
			// Evidence from an unconnected UDP socket names only the local port.
			pendingKey = keyFor(netip.AddrPortFrom(unspecified(p.Source.Addr()), p.Source.Port()), p.Destination, 17)
		}
	}
	if pending, ok := c.pendingSocket[pendingKey]; ok {
		delete(c.pendingSocket, pendingKey)
		if now.Sub(pending.seen) <= pendingSocketTTL {
			attachSocketDomain(f, pending.stream)
		}
	}
	if p.Protocol == 6 || p.Protocol == 17 {
		chooseDomain(f)
	}
	if pending, ok := c.pendingTLS[key]; ok {
		delete(c.pendingTLS, key)
		if now.Sub(pending.seen) <= 2*time.Second {
			c.applyTLSEvent(f, pending.event)
		}
	}
	if p.Protocol == 6 {
		switch {
		case p.RST:
			if !f.Closed && f.SYNSeen && !f.SynAck && p.Source == f.Target {
				c.noteAttempt(f, true, p.CapturedAt) // The target refused the connection.
			}
			f.TCPState, f.Closed = "reset", true
		case p.FIN:
			if p.Source == f.Key.A {
				f.FinA = true
			} else {
				f.FinB = true
			}
			if f.FinA && f.FinB {
				f.TCPState, f.Closed = "closed", true
			} else {
				f.TCPState = "closing"
			}
		}
	}
	if disposable(f) {
		c.evictionBlocked = false
	}
}

func named(s *domain.Stream) bool { return s != nil && s.Named() }

// clientBytes returns the parse of the client's own bytes: the captured
// packets when they named the connection, otherwise the socket-layer copy,
// which sees the same bytes regardless of interface, segmentation or proxy.
func clientBytes(f *flow) *domain.Stream {
	wire := f.WireDomain
	if f.QUICDomain != nil {
		wire = f.QUICDomain
	}
	switch {
	case named(wire):
		return wire
	case named(f.SocketDomain):
		return f.SocketDomain
	case wire != nil && wire.Listed():
		return wire
	case f.SocketDomain != nil:
		return f.SocketDomain
	}
	return wire
}

// chooseDomain picks the strongest name evidence: the client's Host, SNI or
// proxy target, then the OpenSSL process SNI, then a DNS answer for the peer.
// An ECH-offering ClientHello may carry only a provider's public name, so a
// process-observed SNI outranks it without a conflict.
var extraDoHNames []string

func chooseDomain(f *flow) {
	wire := clientBytes(f)
	process := named(f.ProcessDomain)
	processDNS := named(f.DNSDomain) && f.DNSDomain.Kind() == "dns_process"
	switch {
	case named(wire) && !((process || processDNS) && wire.Evidence().ECH):
		if process && f.ProcessDomain.Group() != wire.Group() {
			f.DomainConflict = true
		}
		f.Domain = wire
	case process:
		f.Domain = f.ProcessDomain
	case processDNS:
		f.Domain = f.DNSDomain
	case named(f.DNSDomain):
		f.Domain = f.DNSDomain
	case wire != nil && wire.Listed():
		f.Domain = wire
	case f.ProcessDomain != nil:
		f.Domain = f.ProcessDomain
	case f.Key.Protocol == 6 && f.AppProtocol == "TLS":
		if f.Domain == nil || !f.Domain.Evidence().NoHandshake {
			reason := ""
			if wire != nil {
				reason = wire.Evidence().ParseError
			}
			f.Domain = domain.NewMissedTLSHandshake(reason)
		}
	default:
		if f.Domain == nil || f.Domain.Evidence().EncryptedDNS == nil {
			f.Domain = wire
		}
	}
	if kind := encryptedDNSKind(f); kind != "" {
		if f.Domain == nil {
			f.Domain = domain.NewEncryptedDNS(kind)
		}
		f.Domain.SetEncryptedDNS(kind)
	}
}

func encryptedDNSKind(f *flow) string {
	port := f.Target.Port()
	if !f.Target.IsValid() {
		if f.Key.A.Port() == 853 || f.Key.A.Port() == 443 {
			port = f.Key.A.Port()
		} else {
			port = f.Key.B.Port()
		}
	}
	if port == 853 {
		switch f.Key.Protocol {
		case 6:
			return "DoT"
		case 17:
			return "DoQ"
		}
	}
	if port != 443 || f.Domain == nil {
		return ""
	}
	if kind := f.Domain.Kind(); kind != "tls" && kind != "quic" && kind != "openssl" && kind != "dns" {
		return ""
	}
	name := strings.ToLower(strings.TrimSuffix(f.Domain.Group(), "."))
	if slices.Contains([]string{"dns.google", "cloudflare-dns.com", "dns.quad9.net"}, name) || slices.Contains(extraDoHNames, name) {
		return "DoH"
	}
	return ""
}

func (c *collector) tlsEvent(e tlsprobe.Event) bool {
	key := keyFor(e.Local, e.Remote, 6)
	if !c.acceptPort(e.Local, e.Remote) {
		return false
	}
	f := c.flows[key]
	if f == nil {
		if len(c.pendingTLS) < 1024 {
			if c.pendingTLS == nil {
				c.pendingTLS = make(map[flowKey]pendingTLSEvent)
			}
			c.pendingTLS[key] = pendingTLSEvent{event: e, seen: time.Now()}
		}
		return false
	}
	if !f.takesEvents(time.Now()) {
		return false
	}
	return c.applyTLSEvent(f, e)
}

// lateEventWindow is how long a closed flow still takes its socket's
// events. Events trail their packets by up to the PID ring's 100 ms drain
// interval, so a short connection often closes before its connect and I/O
// events arrive; a later connection on the same tuple would need a new SYN
// within this window to be confused with it.
const lateEventWindow = 2 * time.Second

func (f *flow) takesEvents(now time.Time) bool {
	return !f.Closed || now.Sub(f.Last) < lateEventWindow
}

func (c *collector) applyTLSEvent(f *flow, e tlsprobe.Event) bool {
	if f.ProcessDomain != nil && f.ProcessDomain.Evidence().SNI != e.Hostname {
		f.DomainConflict = true
		return false
	}
	// The kernel probe supplies the socket tuple. Keep the source distinct from
	// on-wire SNI, and never replace an observed HTTP Host or clear SNI.
	if f.ProcessDomain == nil {
		f.ProcessDomain = domain.NewOpenSSLSNI(e.Hostname)
	}
	if e.PID > 0 && len(f.TLSActors) < 8 {
		if f.TLSActors == nil {
			f.TLSActors = make(map[processID]participant)
		}
		actor := participant{PID: e.PID, StartNS: e.StartNS, Name: e.Process}
		f.TLSActors[actor.id()] = actor
	}
	chooseDomain(f)
	if f.Domain == f.ProcessDomain {
		f.AppProtocol, f.AppSource = "TLS", e.Source
	}
	return true
}

func (c *collector) allFlows() []*flow {
	flows := make([]*flow, 0, len(c.flows)+len(c.retired))
	for _, f := range c.flows {
		flows = append(flows, f)
	}
	return append(flows, c.retired...)
}

func addFlowIO(f *flow, id processID, operation string, bytes uint64) {
	if f.IO == nil {
		f.IO = make(map[processID]ioBytes)
	}
	entry := f.IO[id]
	if operation == "send" {
		entry.TX += bytes
	} else {
		entry.RX += bytes
	}
	f.IO[id] = entry
}

func (c *collector) flushPendingKey(key flowKey) {
	for _, sample := range c.pendingIO[key] {
		c.ioUnmatched += sample.Bytes
		c.pendingIOCount--
	}
	delete(c.pendingIO, key)
}

func (c *collector) attachPendingIO(key flowKey, f *flow) {
	for _, sample := range c.pendingIO[key] {
		if time.Since(sample.Seen) <= 2*time.Second {
			addFlowIO(f, sample.Process, sample.Operation, sample.Bytes)
		} else {
			c.ioUnmatched += sample.Bytes
		}
		c.pendingIOCount--
	}
	delete(c.pendingIO, key)
}

func (c *collector) expirePendingIO(now time.Time, flushAll bool) {
	for key, samples := range c.pendingIO {
		kept := samples[:0]
		for _, sample := range samples {
			if flushAll || now.Sub(sample.Seen) > 2*time.Second {
				c.ioUnmatched += sample.Bytes
				c.pendingIOCount--
			} else {
				kept = append(kept, sample)
			}
		}
		if len(kept) == 0 {
			delete(c.pendingIO, key)
		} else {
			c.pendingIO[key] = kept
		}
	}
}

func (c *collector) event(e probe.Event) { c.eventAt(e, time.Now()) }

func (c *collector) eventAt(e probe.Event, now time.Time) {
	if c.debugPID {
		fmt.Fprintf(os.Stderr, "PID event: proto=%d op=%s app-bytes=%d local=%s remote=%s pid=%d netns=%d\n", e.Protocol, e.Operation, e.AppBytes, e.Local, e.Remote, e.PID, e.NetNS)
	}
	e.Local, e.Remote = c.natSocket(e.Local, e.Remote, e.Protocol)
	if e.Operation == "connect_result" {
		c.connectResult(e)
	}
	if e.Protocol == 6 && e.TCP != (probe.TCPInfo{}) {
		key := keyFor(e.Local, e.Remote, 6)
		if f := c.flows[key]; f != nil {
			side := 0
			if e.Local == f.Key.B {
				side = 1
			}
			f.Health.observeKernel(side, e.TCP)
		} else if len(c.pendingTCP) < c.maxFlows || !c.pendingTCP[key].seen.IsZero() {
			if c.pendingTCP == nil {
				c.pendingTCP = make(map[flowKey]pendingTCPState)
			}
			pending := c.pendingTCP[key]
			side := 0
			if e.Local == key.B {
				side = 1
			}
			pending.health.observeKernel(side, e.TCP)
			pending.seen = now
			c.pendingTCP[key] = pending
		}
	}
	if e.Operation == "retransmit" || e.Operation == "tcp_metric" {
		return // No process and no bytes: only the socket's state.
	}
	portMatch := c.acceptPort(e.Local, e.Remote)
	if !portMatch && e.AppBytes == 0 {
		return
	}
	if e.Protocol == 1 || e.Protocol == 58 {
		c.echoSent(e)
		return
	}
	p := participant{PID: e.PID, StartNS: e.StartNS, Name: e.Process}
	if e.AppBytes > 0 {
		if c.pidIO == nil {
			c.pidIO = make(map[processID]processIO)
		}
		id := p.id()
		total, exists := c.pidIO[id]
		if !exists && c.maxFlows > 0 && len(c.pidIO) >= c.maxFlows {
			if e.Operation == "send" {
				c.ioUnindexed.TX += e.AppBytes
			} else {
				c.ioUnindexed.RX += e.AppBytes
			}
			return
		}
		if total.Name == "" {
			total.Name = p.Name
		}
		if e.Operation == "send" {
			total.TX += e.AppBytes
		} else {
			total.RX += e.AppBytes
		}
		c.pidIO[id] = total
		if c.pidSeen == nil {
			c.pidSeen = make(map[processID]time.Time)
		}
		c.pidSeen[id] = now
		key := keyFor(e.Local, e.Remote, e.Protocol)
		if !portMatch {
			c.ioUnmatched += e.AppBytes
		} else if f := c.flows[key]; f != nil && f.takesEvents(now) {
			addFlowIO(f, id, e.Operation, e.AppBytes)
		} else if c.flows[key] == nil && c.pendingIOCount < maxPendingIOSamples {
			if c.pendingIO == nil {
				c.pendingIO = make(map[flowKey][]pendingIOSample)
			}
			c.pendingIO[key] = append(c.pendingIO[key], pendingIOSample{Process: id, Operation: e.Operation, Bytes: e.AppBytes, Seen: now})
			c.pendingIOCount++
		} else {
			c.ioUnmatched += e.AppBytes
		}
	}
	if e.Protocol == 6 && (e.Operation == "send" || e.Operation == "recv") {
		// I/O belongs to the executing PID, which need not be the process that
		// connected or accepted this socket. Keep those roles separate.
		return
	}
	if !portMatch {
		return
	}
	if e.Protocol == 17 && e.Local.Addr().IsUnspecified() {
		key := wildcardKey{Remote: e.Remote, LocalPort: e.Local.Port(), Protocol: 17, Role: e.Role}
		if len(c.wildcards) >= c.maxFlows && c.wildcards[key] == (participant{}) {
			c.droppedRole++
			return
		}
		c.wildcards[key] = mergeParticipant(c.wildcards[key], p)
		c.wildcardSeen[key] = now
		return
	}
	key := keyFor(e.Local, e.Remote, e.Protocol)
	r := c.roles[key]
	if e.Protocol == 17 {
		if e.Local == key.A {
			r.AOwner = mergeParticipant(r.AOwner, p)
		} else if e.Local == key.B {
			r.BOwner = mergeParticipant(r.BOwner, p)
		}
	} else if e.Role == "out" {
		r = roles{Client: p}
	} else {
		r.Server = p
	}
	if len(c.roles) < c.maxFlows || c.roles[key] != (roles{}) {
		c.roles[key] = r
		c.roleSeen[key] = now
	} else {
		c.droppedRole++
	}
	if f := c.flows[key]; f != nil && f.takesEvents(now) {
		if e.Protocol == 6 {
			known := f.Client
			if e.Role == "in" {
				known = f.Server
			}
			if known.PID > 0 && known.id() != p.id() {
				return // Another socket generation may have reused this tuple.
			}
		}
		if e.Protocol == 17 {
			f.Client, f.Server = r.owner(f.Initiator, key), r.owner(f.Target, key)
		} else if e.Role == "out" {
			f.Client = r.Client
		} else {
			f.Server = r.Server
		}
		if e.Protocol == 17 {
			f.ClientWildcard, f.ServerWildcard = nil, nil
		} else if e.Role == "out" {
			f.ClientWildcard = nil
		} else {
			f.ServerWildcard = nil
		}
		if f.Direction == "unknown" && e.Protocol == 6 {
			if c.loopback {
				f.Direction = "local"
			} else {
				f.Direction = map[string]string{"out": "outbound", "in": "inbound"}[e.Role]
			}
		}
		if e.Protocol == 6 && !f.Initiator.IsValid() {
			if e.Role == "out" {
				f.Initiator, f.Target = e.Local, e.Remote
			} else {
				f.Initiator, f.Target = e.Remote, e.Local
			}
		}
	}
}

func (c *collector) expire(now time.Time) {
	c.expirePendingIO(now, false)
	maps.DeleteFunc(c.pendingTCP, func(_ flowKey, pending pendingTCPState) bool { return now.Sub(pending.seen) > 2*time.Second })
	for key, event := range c.pendingTLS {
		if now.Sub(event.seen) > 2*time.Second {
			delete(c.pendingTLS, key)
		}
	}
	for key, pending := range c.pendingSocket {
		if now.Sub(pending.seen) > pendingSocketTTL {
			delete(c.pendingSocket, key)
		}
	}
	for key, ports := range c.fragments {
		if now.Sub(ports.seen) > fragmentTTL {
			delete(c.fragments, key)
		}
	}
	maps.DeleteFunc(c.echoOwners, func(_ echoKey, owner echoOwner) bool { return now.Sub(owner.seen) > echoOwnerIdle })
	maps.DeleteFunc(c.attempts, func(_ netip.Addr, a *attemptSummary) bool { return now.Sub(a.Last) > attemptIdle })
	expiredIDs := make(map[processID]struct{})
	for id, seen := range c.pidSeen {
		if now.Sub(seen) > 5*time.Minute {
			old := c.pidIO[id]
			c.expiredPIDIO.RX += old.RX
			c.expiredPIDIO.TX += old.TX
			c.expiredPIDCount++
			delete(c.pidIO, id)
			delete(c.pidSeen, id)
			expiredIDs[id] = struct{}{}
		}
	}
	if len(expiredIDs) > 0 {
		for _, f := range c.allFlows() {
			for id := range f.IO {
				if _, expired := expiredIDs[id]; expired {
					delete(f.IO, id)
				}
			}
		}
	}
	for key, f := range c.flows {
		if f.WireDomain != nil {
			f.WireDomain.Tick(now)
		}
		if f.NAT != nil && f.Last.After(f.NAT.seen) {
			f.NAT.seen = f.Last // A NAT entry lives as long as its flows.
		}
		if f.QUIC != nil {
			f.QUIC.Tick(now)
			if f.QUIC.Failure() != "" && f.QUICDomain != nil && f.QUICDomain.Evidence().ParseError == "" {
				f.QUICDomain = domain.NewUnknownQUIC(f.QUIC.Failure())
				chooseDomain(f)
			}
		}
		ttl := 5 * time.Minute
		if f.Closed {
			ttl = time.Minute
		}
		if now.Sub(f.Last) <= ttl {
			continue
		}
		c.expireFlow(f, now)
		delete(c.flows, key)
	}
	retained := c.retired[:0]
	for _, f := range c.retired {
		if f.WireDomain != nil {
			f.WireDomain.Tick(now)
		}
		ttl := 5 * time.Minute
		if f.Closed {
			ttl = time.Minute
		}
		if now.Sub(f.Last) > ttl {
			c.expireFlow(f, now)
		} else {
			retained = append(retained, f)
		}
	}
	// The compaction leaves the dropped tail pointing at expired flows, which
	// would keep them and their parser state alive until the next append.
	clear(c.retired[len(retained):])
	c.retired = retained
	for key, seen := range c.roleSeen {
		if now.Sub(seen) > time.Minute {
			delete(c.roles, key)
			delete(c.roleSeen, key)
		}
	}
	for key, seen := range c.wildcardSeen {
		if now.Sub(seen) > time.Minute {
			delete(c.wildcards, key)
			delete(c.wildcardSeen, key)
		}
	}
}

// dnsPeers returns the endpoints whose DNS names can describe a flow: the
// target when the initiator is known, otherwise either endpoint.
func dnsPeers(f *flow) []netip.AddrPort {
	if f.Initiator.IsValid() {
		return []netip.AddrPort{f.Target}
	}
	return []netip.AddrPort{f.Key.A, f.Key.B}
}

// attachDNSHints names flows that have no Host or SNI after a recent DNS
// answer for their peer. The hint stays a separate source and never replaces
// wire or process evidence.
func (c *collector) attachDNSHints() {
	if c.dns == nil {
		return
	}
	for _, f := range c.allFlows() {
		if f.DNSDomain != nil || named(f.Domain) || f.Key.Protocol != 6 && f.Key.Protocol != 17 {
			continue
		}
		if f.Key.Protocol == 17 && f.AppProtocol != "" && f.AppProtocol != "QUIC" {
			continue // DNS, NTP and similar datagrams name no web destination.
		}
		// Only a connection seen from its start must have resolved before it began.
		allowLater := !f.SYNSeen && f.QUIC == nil
		for _, peer := range dnsPeers(f) {
			if name := c.dns.Lookup(peer.Addr(), f.First, allowLater); name != "" {
				f.DNSDomain = domain.NewDNSHint(name)
				chooseDomain(f)
				break
			}
		}
	}
}

func (c *collector) reconcileWildcards() {
	if len(c.wildcards) == 0 {
		return
	}
	bySocket := make(map[wildcardKey][]*flow, len(c.wildcards))
	for key := range c.wildcards {
		key.Role = ""
		bySocket[key] = nil
	}
	for _, f := range c.flows {
		a := wildcardKey{Remote: f.Key.A, LocalPort: f.Key.B.Port(), Protocol: f.Key.Protocol}
		b := wildcardKey{Remote: f.Key.B, LocalPort: f.Key.A.Port(), Protocol: f.Key.Protocol}
		if _, wanted := bySocket[a]; wanted {
			bySocket[a] = append(bySocket[a], f)
		}
		if _, wanted := bySocket[b]; wanted && b != a {
			bySocket[b] = append(bySocket[b], f)
		}
	}
	for key, p := range c.wildcards {
		lookup := key
		lookup.Role = ""
		candidates := bySocket[lookup]
		if len(candidates) > 1 {
			for _, f := range candidates {
				if f.ClientWildcard != nil && *f.ClientWildcard == key {
					f.Client = participant{PID: -1, Name: "ambiguous"}
					f.ClientWildcard = nil
				}
				if f.ServerWildcard != nil && *f.ServerWildcard == key {
					f.Server = participant{PID: -1, Name: "ambiguous"}
					f.ServerWildcard = nil
				}
			}
			continue
		}
		if len(candidates) != 1 || p.PID < 1 {
			continue
		}
		matched := candidates[0]
		if key.Remote == matched.Initiator {
			if matched.Server.PID == 0 || matched.ServerWildcard != nil {
				matched.Server = mergeParticipant(matched.Server, p)
				matched.ServerWildcard = &key
			}
		} else if key.Remote == matched.Target {
			if matched.Client.PID == 0 || matched.ClientWildcard != nil {
				matched.Client = mergeParticipant(matched.Client, p)
				matched.ClientWildcard = &key
			}
		}
	}
}

func Run() (runErr error) {
	var interfaceNames interfaceFlags
	var netnsSpecs interfaceFlags
	flag.Var(&interfaceNames, "interface", "network interfaces to observe (repeat or comma-separate names or glob patterns; default: up to 8, physical first)")
	flag.Var(&netnsSpecs, "netns", "network namespace path, name, pid:PID, or container:ID (repeatable; default: current)")
	duration := flag.Duration("duration", 0, "stop after this duration (default: until Ctrl-C)")
	limit := flag.Int("limit", 30, "number of flows to print")
	filterExpression := flag.String("filter", "", "filter displayed flows, for example 'port:443 dir:outbound proc:curl'; -h lists the keys")
	port := flag.Uint("port", 0, "only index wire flows containing this port; PID socket I/O remains netns-wide")
	debugPID := flag.Bool("debug-pid-events", false, "print raw PID association events to stderr")
	showEnvSecrets := flag.Bool("show-env-secrets", false, "show credential-like environment values in process details (default: hidden)")
	opensslProbe := flag.Bool("openssl-probe", true, "observe SNI in local processes using the system OpenSSL library (default: on)")
	socketSniff := flag.Bool("socket-sniff", true, "read the first 16 KiB each local TCP socket sends and receives, and the QUIC Initials UDP sockets send, to name connections whose handshake packets are not captured (default: on)")
	drops := flag.Bool("drops", false, "aggregate kernel packet drop reasons (extra tracepoint overhead)")
	readFile := flag.String("read", "", "read a socktrail PCAPNG recording without loading probes")
	captureDir := flag.String("capture-dir", "", "directory for on-demand PCAPNG recordings (default: XDG state directory)")
	geoDir := flag.String("geoip-dir", "", "directory containing optional DB-IP Lite MMDB files (default: XDG data directory)")
	dohList := flag.String("doh-list", "", "additional comma-separated DoH service names for encrypted DNS labeling")
	downloadGeo := flag.Bool("download-geoip-db", false, "download the current DB-IP Lite country and ASN databases, then exit")
	output := flag.String("output", "text", "output format: text or json snapshots with --duration, or a live stream: ndjson or msgpack")
	refresh := flag.Duration("refresh", time.Minute, "repeat active flows at this interval in streamed output; below 1m, --socket skips a flow whose content is unchanged since it was sent less than 1m ago")
	logFile := flag.String("log-file", "", "write connection changes to a 0600 NDJSON file while the interactive screen runs")
	socketPath := flag.String("socket", "", "serve the stream on this Unix domain socket instead of standard output; needs --output ndjson or msgpack")
	socketMode := flag.String("socket-mode", "0600", "permission bits for the socket file, octal; a consumer running as another user needs 0660 and a shared group")
	socketKinds := flag.String("socket-kinds", "stats,flow", "frame kinds to publish on --socket, comma-separated: stats, flow. A consumer that only totals per-process traffic sets 'stats' and is spared every flow frame")
	recordBefore := flag.Duration("record-before", 0, "start each recording with the frames of this long before c was pressed; copies every frame, keeping at most 32 MiB (default: off)")
	memoryLimit := flag.String("memory-limit", "auto", "large capture memory limit: auto (512MiB for over 8 interfaces), none, or a size such as 1GiB")
	yes := flag.Bool("yes", false, "confirm capture on more than 8 interfaces without a prompt")
	allowMultiple := flag.Bool("allow-multiple", false, "run even when another socktrail is already running")
	pprofAddress := flag.String("pprof", "", "serve Go pprof on a loopback IP:port, such as 127.0.0.1:6060 (default: off)")
	ebpfStats := flag.Bool("ebpf-stats", false, "collect kernel eBPF runtime and memory statistics at /debug/ebpf; requires --pprof (default: off)")
	var filter processFilter
	flag.Var(&filter.names, "process", "show only these processes: names or globs, comma-separated; the kernel keeps 15 bytes of a name")
	flag.Var(&filter.pids, "pid", "show only these processes and all their descendants: PIDs, comma-separated")
	flag.Var(&filter.cgroups, "cgroup", "show only processes in these cgroups: a path prefix such as /system.slice, or a glob on one directory such as nginx.service or 'docker-*'")
	flag.Var(&filter.containers, "container", "show only containers by name, Compose service, Pod, or 12+ character ID prefix (repeat or comma-separate)")
	configPath := flag.String("config", "", "configuration file of default flags, one per line (default: $XDG_CONFIG_HOME/socktrail/config if present; none skips it)")
	completion := flag.String("completion", "", "print a completion script for bash, zsh or fish, then exit")
	manual := flag.Bool("man", false, "print the manual page, with every filter key and screen key, then exit (read it with: socktrail --man | man -l -)")
	flag.Usage = func() { writeUsage(flag.CommandLine.Output(), flag.CommandLine) }
	flag.Parse()
	if *completion != "" {
		return writeCompletion(os.Stdout, *completion, flag.CommandLine)
	}
	if *manual {
		return writeManual(os.Stdout, flag.CommandLine)
	}
	if err := applyConfig(flag.CommandLine, *configPath); err != nil {
		return err
	}
	if *ebpfStats && *pprofAddress == "" {
		return fmt.Errorf("--ebpf-stats requires --pprof, such as --pprof 127.0.0.1:6060")
	}
	compiledFilter, err := parseFilter(*filterExpression)
	if err != nil {
		return fmt.Errorf("--filter: %w", err)
	}
	extraDoHNames = nil
	for name := range strings.SplitSeq(*dohList, ",") {
		name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if name != "" {
			extraDoHNames = append(extraDoHNames, name)
		}
	}
	if *geoDir == "" {
		var err error
		*geoDir, err = geoip.DefaultDir()
		if err != nil && *downloadGeo {
			return fmt.Errorf("find GeoIP directory: %w", err)
		}
	}
	if *downloadGeo {
		if err := downloadGeoIP(context.Background(), *geoDir); err != nil {
			return err
		}
		fmt.Printf("DB-IP Lite country and ASN databases saved in %s\n%s\n", *geoDir, geoip.Attribution)
		return nil
	}
	geo := geoip.Open(*geoDir)
	defer func() { geo.Close() }()
	autoInterfaces := len(interfaceNames) == 0
	if *port > 65535 || *limit < 1 || *output != "text" && *output != "json" && !streamingOutput(*output) || *recordBefore < 0 || *refresh <= 0 {
		return fmt.Errorf("usage: socktrail [--interface <name>] [--duration 15s] [--port 443] [--limit 30] [--output text|json|ndjson|msgpack] [--refresh 60s] [--record-before 10s]")
	}
	if *output == "json" && *duration == 0 && *readFile == "" {
		return fmt.Errorf("--output json needs --duration: it formats the snapshot")
	}
	if *socketPath != "" && !streamingOutput(*output) {
		return fmt.Errorf("--socket needs --output ndjson or msgpack: it carries the live stream")
	}
	socketFileMode, err := parseSocketMode(*socketMode)
	if err != nil {
		return err
	}
	socketFrameKinds, err := parseSocketKinds(*socketKinds)
	if err != nil {
		return err
	}
	if *logFile != "" && (*duration != 0 || *output != "text") {
		return fmt.Errorf("--log-file requires the interactive screen")
	}
	if *recordBefore > 0 && (*duration > 0 || streamingOutput(*output)) {
		return fmt.Errorf("--record-before applies to recordings made with c on the interactive screen, not to --duration snapshots")
	}
	if *readFile != "" {
		if *duration != 0 || streamingOutput(*output) || len(netnsSpecs) > 0 || len(interfaceNames) > 0 || *drops || *recordBefore != 0 {
			return fmt.Errorf("--read cannot combine with --duration, --output ndjson or msgpack, --netns, --interface, --drops or --record-before")
		}
		return replayPCAPNG(*readFile, *output, *limit, uint16(*port), filter, compiledFilter, geo)
	}
	var processLock *os.File
	if !*allowMultiple {
		processLock, err = lockProcess(processLockPath)
		if err != nil {
			return err
		}
		if processLock != nil {
			defer func() { _ = processLock.Close() }()
		}
	}
	targets, namespaces, err := resolveCaptureTargets(netnsSpecs, interfaceNames)
	if err != nil {
		return err
	}
	defer func() {
		for _, ns := range namespaces {
			_ = ns.file.Close()
		}
	}()
	interfaceNames = make(interfaceFlags, 0, len(targets))
	targetByName := make(map[string]captureTarget, len(targets))
	netNSIDs := make([]uint64, 0, len(namespaces))
	for _, ns := range namespaces {
		netNSIDs = append(netNSIDs, ns.inode)
	}
	for _, target := range targets {
		interfaceNames = append(interfaceNames, target.name)
		targetByName[target.name] = target
	}
	if handled, err := prepareCaptureMemory(interfaceNames, *memoryLimit, *yes, processLock); handled || err != nil {
		return err
	}
	captureInterfaces = interfaceNames
	if *duration == 0 && !streamingOutput(*output) && *debugPID {
		return fmt.Errorf("--debug-pid-events requires --duration to keep the interactive screen readable")
	}
	netNSInode := namespaces[0].inode
	stopSignals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if !signal.Ignored(syscall.SIGHUP) {
		// A hang-up stops cleanly, closing any recording; under nohup it
		// stays ignored.
		stopSignals = append(stopSignals, syscall.SIGHUP)
	}
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals...)
	defer stop()
	ctx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	probeCtx, cancelProbe := context.WithCancel(ctx)
	defer cancelProbe()
	if *ebpfStats {
		stats, err := ebpf.EnableStats(unix.BPF_STATS_RUN_TIME)
		if err != nil {
			return fmt.Errorf("enable eBPF statistics (requires Linux 5.8+ and sufficient privileges): %w", err)
		}
		defer func() { _ = stats.Close() }()
	}
	pprofServer, err := startPprof(*pprofAddress, *ebpfStats)
	if err != nil {
		return err
	}
	if pprofServer != nil {
		defer func() { _ = pprofServer.Close() }()
	}
	events, probeDone, probeStats, err := probe.StartEmbeddedNamespaces(probeCtx, netNSIDs, uint16(*port))
	if err != nil {
		return err
	}
	var dropUpdates <-chan []dropprobe.Sample
	if *drops {
		dropUpdates, err = dropprobe.Start(probeCtx, netNSIDs)
		if err != nil {
			return err
		}
	}
	dropTotals := make(map[string]uint64)
	var tlsEvents <-chan tlsprobe.Event
	var tlsDone <-chan error
	var tlsStats *tlsprobe.Statistics
	tlsStatus := "OpenSSL process probe disabled"
	if *opensslProbe {
		var path string
		tlsEvents, tlsDone, tlsStats, path, err = tlsprobe.StartNamespaces(probeCtx, netNSIDs)
		if err != nil {
			tlsStatus = "OpenSSL process probe unavailable: " + err.Error()
			if os.Geteuid() != 0 && errors.Is(err, os.ErrPermission) {
				tlsStatus += "; run with sudo for full OpenSSL SNI observation"
			}
		} else {
			tlsStatus = "OpenSSL process SNI probe active: " + path
		}
	}
	var streamChunks <-chan sockstream.Chunk
	var streamDone <-chan error
	var streamStats *sockstream.Statistics
	streamStatus := "socket stream capture disabled"
	if *socketSniff {
		streamChunks, streamDone, streamStats, err = sockstream.StartNamespaces(probeCtx, netNSIDs, uint16(*port))
		if err != nil {
			streamStatus = "socket stream capture unavailable: " + err.Error()
		} else {
			streamStatus = "socket stream capture active: first 16 KiB per TCP socket direction, QUIC long-header datagrams per UDP socket"
		}
	}
	type natResult struct {
		netns uint64
		entry conntrack.Entry
	}
	natByNS := make(map[uint64]*natTable, len(namespaces))
	natResults := make(chan natResult, 1024)
	natStatus := "NAT mapping unavailable"
	for _, ns := range namespaces {
		var table *natTable
		var status string
		if err := ns.do(func() error { table, status = startNAT(probeCtx); return nil }); err != nil {
			return err
		}
		if len(natByNS) == 0 {
			natStatus = status
		}
		natByNS[ns.inode] = table
		if table != nil {
			go func() {
				for {
					select {
					case <-probeCtx.Done():
						return
					case entry := <-table.results:
						select {
						case natResults <- natResult{ns.inode, entry}:
						case <-probeCtx.Done():
							return
						}
					}
				}
			}()
		}
	}
	nat := natByNS[namespaces[0].inode]
	activeNAT := 0
	for _, table := range natByNS {
		if table != nil {
			activeNAT++
			if nat == nil {
				nat = table
			}
		}
	}
	if activeNAT > 0 && activeNAT < len(namespaces) {
		natStatus = fmt.Sprintf("NAT mapping active in %d/%d namespaces", activeNAT, len(namespaces))
	}
	streams := make(socketStreams)
	processes := newProcessTable("/proc")
	loadedSockets := make(chan *socketInventory, len(namespaces))
	socketsByNS := make(map[uint64]*socketInventory, len(namespaces))
	for _, ns := range namespaces {
		inv := &socketInventory{procRoot: "/proc", ns: ns, loaded: loadedSockets, done: ctx.Done(), trackListeners: *output == "json" || *duration == 0 && *output == "text"}
		inv.load()
		if inv.loadErr != nil {
			return fmt.Errorf("read socket table in %s: %w", ns.name, inv.loadErr)
		}
		inv.atStart = inv.sockets
		inv.listenStartOverflows, inv.listenStartDrops = inv.listenOverflows, inv.listenDrops
		socketsByNS[ns.inode] = inv
	}
	sockets := socketsByNS[namespaces[0].inode]
	captureSockets := make(map[string]*capture.Socket, len(interfaceNames))
	var captureWG sync.WaitGroup
	defer func() {
		cancelRun()
		captureWG.Wait() // A ring stays mapped until its reader has stopped.
		for _, s := range captureSockets {
			_ = s.Close()
		}
	}()
	// The rings share 16 MiB, at least 4 MiB each. A ring cuts a GSO frame to
	// SnapLength, 15 to a 256 KiB block: at 600,000 such frames a second a
	// lone 4 MiB ring held under half a millisecond and dropped 1%, 16 MiB
	// almost nothing.
	ringSize := captureRingSize(len(interfaceNames))
	for _, name := range interfaceNames {
		target := targetByName[name]
		var s *capture.Socket
		err := target.ns.do(func() error {
			var openErr error
			s, openErr = capture.OpenAs(target.device, name, ringSize)
			return openErr
		})
		if err != nil {
			return err
		}
		captureSockets[name] = s
	}
	// A socket has one batch out at a time: its ring block.
	packets := make(chan capture.Batch, len(interfaceNames))
	packetErrors := make(chan error, len(interfaceNames))
	var recordFrames atomic.Bool
	var history *frameHistory
	if *recordBefore > 0 {
		history = &frameHistory{maxAge: *recordBefore}
		recordFrames.Store(true) // Frames are copied from the start, cut at SnapLength.
	}
	// A recording keeps whole frames; otherwise the rings take SnapLength.
	fullFrames := func(on bool) error {
		recordFrames.Store(on || history != nil)
		for _, s := range captureSockets {
			if err := s.SetFullFrames(on); err != nil {
				return err
			}
		}
		return nil
	}
	for _, name := range interfaceNames {
		s := captureSockets[name]
		captureWG.Go(func() { s.Run(ctx, &recordFrames, packets, packetErrors) })
	}
	go func() {
		captureWG.Wait()
		close(packets)
	}()
	collectors := make(map[string]*collector, len(interfaceNames))
	dnsHintsByNS := make(map[uint64]*domain.DNSCache, len(namespaces))
	for _, ns := range namespaces {
		dnsHintsByNS[ns.inode] = new(domain.DNSCache)
	}
	for i, name := range interfaceNames {
		collectors[name] = &collector{flows: make(map[flowKey]*flow), dns: dnsHintsByNS[targetByName[name].ns.inode], nat: natByNS[targetByName[name].ns.inode], roles: make(map[flowKey]roles), wildcards: make(map[wildcardKey]participant), roleSeen: make(map[flowKey]time.Time), wildcardSeen: make(map[wildcardKey]time.Time), pidIO: make(map[processID]processIO), pidSeen: make(map[processID]time.Time), maxFlows: 20_000, filterPort: uint16(*port), loopback: targetByName[name].device == "lo", interfaceIndex: i, netns: targetByName[name].ns.inode, debugPID: *debugPID && i == 0}
	}
	collectorsByNS := make(map[uint64]map[string]*collector, len(namespaces))
	for name, c := range collectors {
		if collectorsByNS[c.netns] == nil {
			collectorsByNS[c.netns] = make(map[string]*collector)
		}
		collectorsByNS[c.netns][name] = c
	}
	host, _, members := hostCollector(interfaceNames, collectors)
	var hostState hostViewState
	hostState.update(host, members)
	var ui *terminalUI
	if *duration == 0 && !streamingOutput(*output) {
		ui, err = openUI(interfaceNames, netNSInode, collectors)
		if err != nil {
			return err
		}
		defer ui.close()
		ui.showEnvSecrets = *showEnvSecrets
		ui.hostState = &hostState
		ui.tlsProbeStatus = tlsStatus
		ui.connectStatus = probeStats.ConnectStatus
		ui.tlsProbeStats = tlsStats
		ui.streamStatus, ui.streamStats = streamStatus, streamStats
		ui.natStatus, ui.nat = natStatus, nat
		ui.natByNS = natByNS
		ui.geo = geo
		ui.geoDir, ui.showGeo = *geoDir, geo.Available()
		if !geo.Available() {
			ui.geoMessage = "GeoIP unavailable; g to download"
		}
		ui.processes, ui.scopeFilter = processes, filter
		ui.sockets = sockets
		ui.namespaces, ui.socketsByNS = namespaces, socketsByNS
		ui.dropTotals = dropTotals
		ui.filter = *filterExpression
		ui.render(host, 0, 0, 0)
	} else if *output == "text" {
		if autoInterfaces {
			fmt.Printf("socktrail OVERVIEW snapshot: %d capture interfaces, netns=%d; PID socket I/O for whole netns\n", len(interfaceNames), netNSInode)
		} else {
			fmt.Printf("socktrail capture snapshot: interfaces=%s netns=%d; IP observations per interface, PID socket I/O for whole netns\n", strings.Join(interfaceNames, ","), netNSInode)
		}
		fmt.Println(tlsStatus)
		fmt.Println(streamStatus)
		fmt.Println(geo.Status())
		fmt.Println(natStatus)
	}
	currentCollector := func() *collector {
		if ui.mode == viewLog {
			return host
		}
		if ui.hostScope && ui.mode != viewInterfaces {
			return host
		}
		return collectors[ui.interfaceName]
	}
	var summary sessionSummary
	var stream *streamSink
	var outputTarget io.WriteCloser
	var outputWriter *streamWriter
	var outputDone <-chan struct{}
	var streamStart time.Time
	var lastStats time.Time
	var lastOutput map[uint64]time.Time
	if streamingOutput(*output) {
		streamStart, lastStats = time.Now(), time.Now()
		if *socketPath == "" {
			outputTarget = streamOutput{os.Stdout}
			stream, err = newStreamSink(*output, outputTarget, nil, allStreamFrameKinds())
		} else {
			hub, hubErr := listenStreamSocket(*socketPath, socketFileMode)
			if hubErr != nil {
				return hubErr
			}
			defer hub.close()
			stream, err = newStreamSink(*output, nil, hub, socketFrameKinds)
		}
		if err != nil {
			return err
		}
		stream.setRefreshInterval(*refresh)
	} else if *logFile != "" {
		writer, err := openChangeLog(*logFile)
		if err != nil {
			return err
		}
		outputTarget = writer
		stream, err = newStreamSink("ndjson", writer, nil, allStreamFrameKinds())
		if err != nil {
			return errors.Join(err, writer.Close())
		}
	}
	if stream != nil {
		if outputTarget != nil {
			outputWriter = newStreamWriter(outputTarget)
			stream.writer = outputWriter
			outputDone = outputWriter.done
			defer func() {
				cancelRun()
				runErr = errors.Join(runErr, outputWriter.Close())
			}()
		}
		lastOutput = make(map[uint64]time.Time)
	}
	if ui != nil {
		summary.sample(collectors)
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	tickCh := ticker.C
	var keys <-chan uiInput
	var geoDone <-chan error
	if ui != nil {
		keys = ui.keys
	}
	var recording *captureSession
	defer func() {
		if recording != nil {
			_ = recording.Close()
		}
	}()
	stopRecording := func(reason string) {
		if recording == nil {
			return
		}
		snapErr := fullFrames(false)
		closeErr := recording.Close()
		if ui != nil {
			ui.capturePath = recording.path
			ui.captureStatus = fmt.Sprintf("saved %s (%d packets, %s)", filepath.Base(recording.path), recording.writer.Packets, reason)
			if closeErr != nil {
				ui.captureStatus = "PCAPNG close failed: " + closeErr.Error()
			} else if snapErr != nil {
				ui.captureStatus += "; capture length not restored: " + snapErr.Error()
			}
		}
		recording = nil
	}
	if *duration > 0 {
		// The window starts once capture runs: an older kernel's verifier can
		// take seconds to load the probes.
		time.AfterFunc(*duration, cancelRun)
	}
	stopCh := ctx.Done()
	for packets != nil || events != nil || tlsEvents != nil || streamChunks != nil || dropUpdates != nil {
		select {
		case <-outputDone:
			return fmt.Errorf("write %s output: %w", stream.format, outputWriter.err)
		case samples, ok := <-dropUpdates:
			if !ok {
				dropUpdates = nil
				continue
			}
			for _, sample := range samples {
				dropTotals[sample.Reason] += sample.Count
				first := true
				for _, name := range interfaceNames {
					c := collectors[name]
					if c.netns == sample.NetNS {
						c.recordDrop(sample, first)
						first = false
					}
				}
			}
		case <-tickCh:
			if ui != nil {
				summary.sample(collectors)
			}
			if recording != nil && !time.Now().Before(recording.until) {
				stopRecording("15s complete")
			}
			if history != nil {
				history.trim(time.Now())
			}
			processes.expire(time.Now())
			for _, hints := range dnsHintsByNS {
				hints.Expire(time.Now())
			}
			streams.expire(time.Now())
			for _, table := range natByNS {
				if table != nil {
					table.expire(time.Now())
				}
			}
			for _, name := range interfaceNames {
				c := collectors[name]
				c.expire(time.Now())
				c.reconcileWildcards()
				c.attachDNSHints()
				stats, err := captureSockets[name].Statistics()
				if err != nil {
					return err
				}
				c.kernelReceived += uint64(stats.Received)
				c.kernelDropped += uint64(stats.Dropped)
			}
			interval := socketTableInterval
			if sockets.trackListeners {
				interval = 5 * time.Second
			}
			scanPIDs := sync.OnceValue(func() map[uint64]int { return socketPIDs("/proc") })
			for id, inv := range socketsByNS {
				if time.Since(inv.read) >= interval {
					inv.refresh(collectorsByNS[id], time.Now(), scanPIDs)
				}
			}
			if ui != nil && !ui.closed || stream != nil {
				if ui != nil && !ui.closed {
					ui.sampleAll(collectors, time.Now())
				}
				var sources map[*flow]*flow
				oldHost := host
				host, sources, members = hostState.collect(interfaceNames, collectors)
				correlateProcessDNS(host, hostState.history, collectors, interfaceNames, time.Now())
				replacements := hostState.update(host, members)
				if stream != nil {
					stream.adoptClients()
				}
				if stream != nil && stream.active() {
					scope := newProcessScope(processes, filter)
					// The handshake, the changes and the refreshes carry the same
					// connections; a snapshot row outside them would never change
					// again for the subscriber.
					inStream := func(f *flow) bool {
						return scope.flow(f, host) && matchesFilter(compiledFilter, f, host, processes, geo, "")
					}
					buildStats := func(at time.Time) streamSummary {
						return streamSummary{
							At:               at,
							IPPackets:        host.packets,
							IPBytes:          host.bytes,
							ProcessIO:        processesJSON(host, 0, processes, scope), // Every process, not the --limit rows.
							IOUnmatchedBytes: host.ioUnmatched,
							IOUnindexed:      streamIOBytes{RXBytes: host.ioUnindexed.RX, TXBytes: host.ioUnindexed.TX},
							ExpiredPIDIO:     streamIOBytes{RXBytes: host.expiredPIDIO.RX, TXBytes: host.expiredPIDIO.TX},
							ExpiredPIDCount:  host.expiredPIDCount,
							Probes:           probesJSON(probeStats, tlsStatus, tlsStats, streamStatus, streamStats, natStatus, natByNS, nat),
						}
					}
					// A subscriber receives the handshake, the current view and the
					// first summary before any increment, so it never has to guess
					// the state it joined in.
					if err := stream.greet(func(send func(any) error) error {
						hello := streamHello{
							Version: 1, Mode: "live", Interfaces: interfaceNames,
							Filter:  strings.TrimSpace(filter.String() + " " + *filterExpression),
							Probes:  probesJSON(probeStats, tlsStatus, tlsStats, streamStatus, streamStats, natStatus, natByNS, nat),
							Started: streamStart,
						}
						if err := send(streamFrame{Kind: streamKindHello, Hello: &hello}); err != nil {
							return err
						}
						for id, f := range hostState.displayed {
							if !inStream(f) {
								continue
							}
							row := jsonFlowFor(f, id, processes, geo)
							row.Changes = []string{"snapshot"}
							if err := send(row); err != nil {
								return err
							}
							if lastOutput[id].IsZero() {
								lastOutput[id] = time.Now()
							}
						}
						stats := buildStats(time.Now())
						return send(streamFrame{Kind: streamKindStats, Stats: &stats})
					}); err != nil {
						return fmt.Errorf("write %s handshake: %w", stream.format, err)
					}
					stream.beginBatch()
					if now := time.Now(); stream.hub != nil && now.Sub(lastStats) >= *refresh {
						stats := buildStats(now)
						if err := stream.writeFrame(streamFrame{Kind: streamKindStats, Stats: &stats}); err != nil {
							return fmt.Errorf("write %s stats: %w", stream.format, err)
						}
						lastStats = now
					}
					for _, change := range hostState.lastChanges {
						if !inStream(change.Flow) {
							continue
						}
						row := jsonFlowFor(change.Flow, change.ID, processes, geo)
						row.Changes = change.Changes
						if err := stream.flow(row); err != nil {
							return fmt.Errorf("write %s: %w", stream.format, err)
						}
						lastOutput[change.ID] = time.Now()
					}
					for id, f := range hostState.displayed {
						if last := lastOutput[id]; f.End != flowOngoing || last.IsZero() || time.Since(last) < *refresh || !inStream(f) {
							continue
						}
						row := jsonFlowFor(f, id, processes, geo)
						row.Changes = []string{"refresh"}
						// Skip redundant socket refreshes; stdout/log rows stay unchanged.
						if err := stream.refreshFlow(row); err != nil {
							return fmt.Errorf("write %s refresh: %w", stream.format, err)
						}
						lastOutput[id] = time.Now()
					}
					for id := range lastOutput {
						if hostState.displayed[id] == nil {
							delete(lastOutput, id)
							stream.forgetFlow(id)
						}
					}
					stream.flushBatch()
				}
				if ui != nil && !ui.closed {
					for _, previous := range oldHost.allFlows() {
						delete(ui.rates, previous)
					}
					for merged, source := range sources {
						ui.rates[replacements[merged]] = ui.rates[source]
					}
					trendCollector := collectors[ui.interfaceName]
					if ui.hostScope {
						trendCollector = host
					}
					ui.sampleTrends(trendCollector, time.Now())
					ui.render(currentCollector(), probeStats.Received.Load(), probeStats.KernelLost.Load(), probeStats.Dropped.Load())
				}
			}
		case input := <-keys:
			if ui.handleInput(input, currentCollector()) {
				stopRecording("stopped on exit")
				ui.close()
				keys = nil
				cancelRun()
				continue
			}
			if ui.geoDownload {
				ui.geoDownload = false
				result := make(chan error, 1)
				geoDone = result
				go func() { result <- downloadGeoIP(ctx, *geoDir) }()
			}
			if ui.captureToggle {
				ui.captureToggle = false
				if recording != nil {
					stopRecording("stopped by user")
				} else {
					selected, selectedPID := ui.selectedFlowRef, processID{}
					if ui.mode == viewPID && !ui.focusBottom {
						rows := ui.rows(currentCollector(), viewPID)
						if ui.selected < len(rows) {
							selectedPID = rows[ui.selected].pidID
						}
						selected = nil
					}
					var err error
					recording, err = startCapture(*captureDir, interfaceNames, selected, selectedPID, collectors)
					if err != nil {
						ui.captureStatus = "capture: " + err.Error()
					} else {
						ui.capturePath = recording.path
						ui.captureStatus = fmt.Sprintf("recording %s for 15s; c stops", recording.label)
						if history != nil {
							ui.captureStatus = fmt.Sprintf("recording %s from %s before, for 15s; c stops", recording.label, *recordBefore)
						}
						if err := fullFrames(true); err != nil {
							ui.captureStatus = "capture: frames may be cut short: " + err.Error()
						}
						if history != nil {
							for _, h := range history.frames {
								if err := recording.Write(h.packet, h.flow); err != nil {
									stopRecording(err.Error())
									break
								}
							}
						}
					}
				}
			}
			ui.render(currentCollector(), probeStats.Received.Load(), probeStats.KernelLost.Load(), probeStats.Dropped.Load())
		case err := <-geoDone:
			geoDone = nil
			reloaded := geoip.Open(*geoDir)
			geo.Close()
			geo = reloaded
			ui.geo, ui.geoLoading = geo, false
			ui.showGeo = geo.Available()
			if err != nil {
				ui.geoMessage = "GeoIP download failed: " + err.Error()
			} else {
				ui.geoMessage = "GeoIP loaded; g hides the columns"
			}
			if !ui.closed {
				ui.render(currentCollector(), probeStats.Received.Load(), probeStats.KernelLost.Load(), probeStats.Dropped.Load())
			}
		case batch, ok := <-packets:
			if !ok {
				packets = nil
				continue
			}
			// A batch is one ring block of one socket: one interface, one clock read.
			collector, now := collectors[batch.Packets[0].Interface], time.Now()
			for i := range batch.Packets {
				p := &batch.Packets[i]
				collector.packetAt(*p, now)
				if recording == nil && history == nil {
					continue
				}
				f := collector.flows[packetKey(p)]
				if recording != nil {
					if err := recording.Write(*p, f); err != nil {
						stopRecording(err.Error())
					}
				}
				if history != nil {
					history.add(*p, f)
				}
			}
			batch.Release()
		case batch, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			now := time.Now()
			for _, e := range batch {
				e.StartNS = tickStartNS(e.StartNS)
				processes.observeAt(e, now)
				inv := socketsByNS[e.NetNS]
				if e.Operation == "accept" && e.Protocol == 6 && inv != nil && inv.trackListeners {
					if inv.accepted == nil {
						inv.accepted = make(map[uint16]uint64)
					}
					inv.accepted[e.Local.Port()]++
				}
				for _, name := range interfaceNames {
					if collectors[name].netns == e.NetNS {
						collectors[name].eventAt(e, now)
					}
				}
			}
		case e, ok := <-tlsEvents:
			if !ok {
				tlsEvents = nil
				continue
			}
			e.StartNS = tickStartNS(e.StartNS)
			for _, name := range interfaceNames {
				if collectors[name].netns == e.NetNS {
					collectors[name].tlsEvent(e)
				}
			}
		case chunk, ok := <-streamChunks:
			if !ok {
				streamChunks = nil
				continue
			}
			if stream := streams.add(chunk, time.Now()); stream != nil {
				for _, name := range interfaceNames {
					if collectors[name].netns == stream.netns {
						collectors[name].socketEvidence(stream)
					}
				}
			}
		case next := <-loadedSockets:
			socketsByNS[next.ns.inode].apply(next, collectorsByNS[next.ns.inode])
		case e := <-natResults:
			entry := natByNS[e.netns].add(e.entry, time.Now())
			for _, name := range interfaceNames {
				if collectors[name].netns == e.netns {
					collectors[name].linkNAT(entry)
				}
			}
		case err := <-streamDone:
			if err != nil {
				streamStatus = "socket stream capture stopped: " + err.Error()
				if ui != nil {
					ui.streamStatus = streamStatus
				}
			}
			streamDone = nil
		case err := <-packetErrors:
			return err
		case err := <-probeDone:
			if err != nil {
				return err
			}
			probeDone = nil
		case err := <-tlsDone:
			if err != nil {
				tlsStatus = "OpenSSL process probe stopped: " + err.Error()
				if ui != nil {
					ui.tlsProbeStatus = tlsStatus
				}
			}
			tlsDone = nil
		case <-stopCh:
			stopRecording("stopped")
			stopCh = nil
			tickCh = nil
			keys = nil
		}
	}
	if *duration > 0 && *output == "text" {
		if tlsStats != nil {
			fmt.Printf("OpenSSL SNI events %d invalid %d dropped %d\n", tlsStats.Received.Load(), tlsStats.Invalid.Load(), tlsStats.Dropped.Load())
		}
		if streamStats != nil {
			fmt.Printf("Socket stream chunks %d kernel-lost %d dropped %d invalid %d\n", streamStats.Received.Load(), streamStats.KernelLost.Load(), streamStats.Dropped.Load(), streamStats.Invalid.Load())
		}
		if nat != nil {
			total := natTotals(natByNS, natStatus)
			fmt.Printf("NAT lookups %d  NAT'd %d  queue full %d  failed %d\n", total.Lookups, total.Translated, total.QueueFull, total.Failed)
		}
	}
	scanPIDs := sync.OnceValue(func() map[uint64]int { return socketPIDs("/proc") })
	for id, inv := range socketsByNS {
		inv.refreshNow(collectorsByNS[id], scanPIDs)
	}
	for _, name := range interfaceNames {
		c := collectors[name]
		c.reconcileWildcards()
		c.attachDNSHints()
		c.expirePendingIO(time.Now(), true)
		packetStats, err := captureSockets[name].Statistics()
		if err != nil {
			return err
		}
		c.kernelReceived += uint64(packetStats.Received)
		c.kernelDropped += uint64(packetStats.Dropped)
	}
	if ui != nil {
		summary.sample(collectors)
		ui.close()
		if ui.capturePath != "" {
			fmt.Printf("PCAPNG: %s (%s)\n", ui.capturePath, ui.captureStatus)
		}
		var packets, ipBytes, dropped uint64
		for _, name := range interfaceNames {
			c := collectors[name]
			packets += c.packets
			ipBytes += c.bytes
			dropped += c.kernelDropped
		}
		summary.print(os.Stdout, len(interfaceNames), packets, ipBytes, dropped, probeStats.KernelLost.Load())
		if !autoInterfaces {
			for _, name := range interfaceNames {
				c := collectors[name]
				fmt.Printf("  %s: %d IP packets, %d IP bytes, capture drops %d\n", name, c.packets, c.bytes, c.kernelDropped)
			}
		}
	} else if *output == "json" {
		snapshot := jsonSnapshot{
			Version: 1, Netns: netNSInode, Interfaces: interfaceNames, GeoIP: geo.Status(), Drops: dropsJSON(dropTotals),
			Probes: probesJSON(probeStats, tlsStatus, tlsStats, streamStatus, streamStats, natStatus, natByNS, nat),
		}
		scope := newProcessScope(processes, filter)
		// A service's connections span every interface, like the host view.
		host, _, members = hostCollector(interfaceNames, collectors)
		correlateProcessDNS(host, hostState.history, collectors, interfaceNames, time.Now())
		hostState.update(host, members)
		if autoInterfaces {
			snapshot.Reports = []jsonReport{reportJSON(host, "OVERVIEW", *limit, processes, scope, geo, hostState.displayedIDs(), compiledFilter)}
		} else {
			for _, name := range interfaceNames {
				snapshot.Reports = append(snapshot.Reports, reportJSON(collectors[name], name, *limit, processes, scope, geo, nil, compiledFilter))
			}
		}
		snapshot.Filter = strings.TrimSpace(filter.String() + " " + *filterExpression)
		snapshot.Processes = processesJSON(host, *limit, processes, scope)
		snapshot.Services = servicesJSON(host, processes, scope)
		if len(namespaces) == 1 {
			snapshot.Listeners = listenersJSON(host, sockets, processes, scope)
		} else {
			for _, ns := range namespaces {
				var names []string
				for name := range collectorsByNS[ns.inode] {
					names = append(names, name)
				}
				local, _, _ := hostCollector(names, collectors)
				items := listenersJSON(local, socketsByNS[ns.inode], processes, scope)
				for i := range items {
					items[i].NetNS = ns.name
				}
				snapshot.Listeners = append(snapshot.Listeners, items...)
			}
		}
		for _, inv := range socketsByNS {
			snapshot.ListenOverflows += inv.listenOverflows - inv.listenStartOverflows
			snapshot.ListenDrops += inv.listenDrops - inv.listenStartDrops
		}
		for _, group := range hostState.failureGroups(scope, host) {
			var ids []uint64
			var first, last time.Time
			for i, f := range group.Flows {
				if matchesFilter(compiledFilter, f, host, processes, geo, "") {
					ids = append(ids, group.IDs[i])
					if first.IsZero() || f.Last.Before(first) {
						first = f.Last
					}
					if f.Last.After(last) {
						last = f.Last
					}
				}
			}
			if len(ids) == 0 {
				continue
			}
			snapshot.Failures = append(snapshot.Failures, jsonFailure{
				Reason: group.Reason, Process: group.Process.Name, PID: group.Process.PID,
				Target: group.Target.String(), Count: len(ids), First: first, Last: last, IDs: ids,
			})
		}
		encoder := json.NewEncoder(os.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(snapshot)
	} else if streamingOutput(*output) {
		return nil
	} else {
		scope := newProcessScope(processes, filter)
		if filter.active() {
			fmt.Printf("\nOnly processes matching %s, with their descendants for pid, and the flows and socket I/O they take part in.\n", filter)
		}
		host, _, members = hostCollector(interfaceNames, collectors)
		correlateProcessDNS(host, hostState.history, collectors, interfaceNames, time.Now())
		if autoInterfaces {
			hostState.update(host, members)
			printReport(*host, "OVERVIEW", *limit, probeStats, scope, flowFilter{compiledFilter, processes, geo})
		} else {
			for _, name := range interfaceNames {
				printReport(*collectors[name], name, *limit, probeStats, scope, flowFilter{compiledFilter, processes, geo})
			}
		}
		printPIDIO(host, *limit, processes, scope)
		printServices(host, *limit, processes, scope)
	}
	return nil
}

// reportFlows returns a snapshot's flows in scope, most bytes first.
func reportFlows(c *collector, scope *processScope) []*flow {
	flows := slices.DeleteFunc(c.allFlows(), func(f *flow) bool { return !scope.flow(f, c) })
	slices.SortFunc(flows, func(a, b *flow) int { return cmp.Compare(b.RX+b.TX, a.RX+a.TX) })
	return flows
}

type flowFilter struct {
	conditions []condition
	processes  *processTable
	geo        *geoip.DB
}

func (selection flowFilter) apply(flows []*flow, c *collector) []*flow {
	if len(selection.conditions) == 0 {
		return flows
	}
	return slices.DeleteFunc(flows, func(f *flow) bool {
		return !matchesFilter(selection.conditions, f, c, selection.processes, selection.geo, "")
	})
}

func parseFailures(flows []*flow) int {
	var failures int
	for _, f := range flows {
		if f.Domain != nil && f.Domain.Evidence().ParseError != "" {
			failures++
		}
	}
	return failures
}

func printReport(c collector, interfaceName string, limit int, probeStats *probe.Statistics, scope *processScope, selection ...flowFilter) {
	flows := reportFlows(&c, scope)
	if len(selection) > 0 {
		flows = selection[0].apply(flows, &c)
	}
	if interfaceName == "OVERVIEW" {
		fmt.Printf("\nOVERVIEW: %d observed flows; IP bytes below use one capture point per flow, not an exact whole-host total; a NAT's two tuples are one flow once conntrack links them\n", len(flows))
	} else {
		fmt.Printf("\n%s: %d IP packets, %d IP bytes, %d retained flows, %d expired flows, %d packets without flow index\n", interfaceName, c.packets, c.bytes, len(flows), c.expiredFlows, c.droppedFlow)
	}
	if c.expiredRX+c.expiredTX+c.unindexedRX+c.unindexedTX > 0 {
		fmt.Printf("detail unavailable: expired RX=%d TX=%d; unindexed RX=%d TX=%d\n", c.expiredRX, c.expiredTX, c.unindexedRX, c.unindexedTX)
	}
	fmt.Printf("capture status: AF_PACKET delivered=%d dropped=%d, truncated IP packets=%d; PID events=%d ring-lost=%d queue-dropped=%d invalid=%d index-dropped=%d; parse failures=%d\n", c.kernelReceived, c.kernelDropped, c.truncated, probeStats.Received.Load(), probeStats.KernelLost.Load(), probeStats.Dropped.Load(), probeStats.Invalid.Load(), c.droppedRole, parseFailures(flows))
	if interfaceName == "OVERVIEW" {
		fmt.Printf("PID socket I/O: %dB without PID index; separate from observed IP bytes\n", c.ioUnindexed.RX+c.ioUnindexed.TX)
	} else {
		fmt.Printf("PID socket I/O: %dB without selected interface/port flow, %dB without PID index; separate from IP packet bytes\n", c.ioUnmatched, c.ioUnindexed.RX+c.ioUnindexed.TX)
	}
	if c.loopback {
		fmt.Println("lo: duplicate receive copies omitted; TX/RX columns reflect capture direction, not two local sockets")
	}
	fmt.Println("PROTO APP            STATE       DIR              IFACE        SOURCE                  TARGET                  RX B      TX B      RTT        RETX    ORIGIN ENDPOINT PID  TARGET ENDPOINT PID  DETAIL")
	for _, f := range flows[:min(limit, len(flows))] {
		proto := flowProtocol(f)
		src, dst := displayedEndpoints(f)
		detail := flowName(f)
		if f.Domain != nil {
			if explanation := f.Domain.Evidence().Detail(); explanation != "" {
				detail += " (" + explanation + ")"
			}
		}
		if len(f.TLSActors) > 0 {
			ids := slices.SortedFunc(maps.Keys(f.TLSActors), func(a, b processID) int { return a.PID - b.PID })
			var builder strings.Builder
			builder.WriteString(detail)
			for _, id := range ids {
				fmt.Fprintf(&builder, " OpenSSL-PID=%d", id.PID)
			}
			detail = builder.String()
		}
		if f.DomainConflict {
			detail += " DOMAIN-CONFLICT"
		}
		if f.NAT != nil {
			detail += " [" + f.NAT.String() + "]"
		}
		if tcp := kernelDetail(f); tcp != "" {
			detail += " [tcp " + tcp + "]"
		}
		retx, _ := retransmits(f)
		rtt, _ := flowRTT(f)
		fmt.Printf("%-6s %-14s %-11s %-16s %-12s %-23s %-23s %-9d %-9d %-10s %-7d %-20s %-20s %s\n", proto, f.AppProtocol, flowState(f), f.Direction, interfaceList(f.Interfaces, 0), src, dst, f.RX, f.TX, formatSYNRTT(rtt), retx, formatPID(f.Client), formatPID(f.Server), detail)
	}
	fmt.Println("PID identity = PID@process-start-ns; TCP endpoints are initiator/acceptor, UDP endpoints follow the first datagram. First-packet direction is inferred. ? means unknown TCP initiator. ICMP PIDs cover echo requests sent from this host. RTT and RETX are the kernel's for a local socket, otherwise the SYN handshake sample and overlapping captured segments.")
	if interfaceName == "OVERVIEW" {
		fmt.Println("Domain IP bytes are single-point observations; NAT-transformed paths may still appear as separate connections.")
	}
	if sources := attemptSources(c.attempts); len(sources) > 0 && scope == nil { // Attempts have no process.
		fmt.Println("Inbound attempts without a connection (refused or unanswered), most ports first:")
		for _, source := range sources[:min(len(sources), 10)] {
			fmt.Printf("  %-39s %s\n", source, c.attempts[source])
		}
	}
	printDomains(flows)
	if interfaceName == "OVERVIEW" && c.expiredDomainRX+c.expiredDomainTX > 0 {
		fmt.Printf("expired domain detail (single-point observed IP bytes): RX=%d TX=%d\n", c.expiredDomainRX, c.expiredDomainTX)
	}
}

// pidIOOrder lists processes by socket I/O, most bytes first.
func pidIOOrder(totals map[processID]processIO) []processID {
	return slices.SortedFunc(maps.Keys(totals), func(a, b processID) int {
		return cmp.Compare(totals[b].RX+totals[b].TX, totals[a].RX+totals[a].TX)
	})
}

func printPIDIO(c *collector, limit int, processes *processTable, scope *processScope) {
	totals := c.pidIO
	ids := slices.DeleteFunc(pidIOOrder(totals), func(id processID) bool { return !scope.process(id, totals[id].Name) })
	fmt.Println("\nPID socket I/O (application bytes, independent of IP packet totals):")
	if c.expiredPIDCount > 0 || c.ioUnindexed.RX+c.ioUnindexed.TX > 0 {
		fmt.Printf("expired PID detail: %d identities, RX=%d TX=%d; unindexed RX=%d TX=%d\n", c.expiredPIDCount, c.expiredPIDIO.RX, c.expiredPIDIO.TX, c.ioUnindexed.RX, c.ioUnindexed.TX)
	}
	fmt.Println("PID@START                    PROCESS          PPID     SERVICE                          RX B       TX B")
	for _, id := range ids[:min(limit, len(ids))] {
		v := totals[id]
		parent, service := "-", "unknown cgroup"
		if m := processes.meta(id); m != nil {
			if m.Parent.PID > 0 {
				parent = strconv.Itoa(m.Parent.PID)
			}
			_, service, _ = processes.serviceFor(processes.cgroupOf(m))
		}
		fmt.Printf("%-28s %-16s %-8s %-32s %-10d %d\n", fmt.Sprintf("%d@%d", id.PID, id.StartNS), v.Name, parent, service, v.RX, v.TX)
	}
}

// printServices sums the socket I/O by systemd unit or container.
func printServices(c *collector, limit int, processes *processTable, scope *processScope) {
	services := serviceTotals(c, processes, scope)
	fmt.Println("\nService socket I/O (processes grouped by systemd unit or container through their cgroup):")
	fmt.Println("SERVICE                          PROCS  CONNS  RX B       TX B       CGROUP")
	for _, s := range services[:min(limit, len(services))] {
		fmt.Printf("%-32s %-6d %-6d %-10d %-10d %s\n", s.Label, len(s.Processes), s.Connections, s.RX, s.TX, s.Cgroup)
	}
}

type domainTotals struct {
	Connections uint64
	RX, TX      uint64
	Requests    uint64
	UnknownPID  uint64
	Inbound     uint64
	Outbound    uint64
	Local       map[netip.Addr]struct{}
}

func flowLocalAddress(f *flow) netip.Addr {
	switch f.Direction {
	case "inbound":
		return f.Target.Addr()
	case "outbound":
		return f.Initiator.Addr()
	default:
		return netip.Addr{}
	}
}

// domainSummary totals the flows per domain page row and returns the row
// labels, most bytes first.
func domainSummary(flows []*flow) (map[string]*domainTotals, []string) {
	totals := make(map[string]*domainTotals)
	for _, f := range flows {
		if f.Domain == nil || !f.Domain.Listed() {
			continue
		}
		e := f.Domain.Evidence()
		row := totals[e.Label()]
		if row == nil {
			row = new(domainTotals)
			totals[e.Label()] = row
		}
		row.Connections++
		switch f.Direction {
		case "inbound":
			row.Inbound++
		case "outbound":
			row.Outbound++
		}
		if local := flowLocalAddress(f); local.IsValid() {
			if row.Local == nil {
				row.Local = make(map[netip.Addr]struct{})
			}
			row.Local[local] = struct{}{}
		}
		row.RX += f.RX
		row.TX += f.TX
		if f.Client.PID == 0 && f.Server.PID == 0 {
			row.UnknownPID++
		}
		for _, count := range e.Hosts {
			row.Requests += count
		}
	}
	labels := slices.SortedFunc(maps.Keys(totals), func(a, b string) int {
		return cmp.Compare(totals[b].RX+totals[b].TX, totals[a].RX+totals[a].TX)
	})
	return totals, labels
}

func printDomains(flows []*flow) {
	totals, labels := domainSummary(flows)
	var pageBytes, connections uint64
	for _, row := range totals {
		pageBytes += row.RX + row.TX
		connections += row.Connections
	}
	fmt.Printf("\nDomain summary (HTTP Host, TLS/QUIC SNI, PROXY target, OpenSSL SNI, DNS answer hint): %d IP bytes on %d recognized connections (subset of capture)\n", pageBytes, connections)
	fmt.Println(httpsCoverage(flows))
	fmt.Println("SOURCE DOMAIN                                   CONNS RX B      TX B      HTTP HOST COUNT  PID UNKNOWN")
	for _, label := range labels {
		row := totals[label]
		fmt.Printf("%-47s %-5d %-9d %-9d %-16d %d\n", label, row.Connections, row.RX, row.TX, row.Requests, row.UnknownPID)
	}
}

func formatPID(p participant) string {
	if p.PID < 0 {
		return "ambiguous"
	}
	if p.PID == 0 {
		return "unknown"
	}
	return fmt.Sprintf("%d@%d(%s)", p.PID, p.StartNS, p.Name)
}
