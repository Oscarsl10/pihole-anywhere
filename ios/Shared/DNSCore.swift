import Foundation
import Darwin

/// Shared DNS logic: Pi-hole detection, UDP forwarding and IPv4/UDP packets.
enum DNSCore {
    static let virtualDNS = "10.111.222.1"
    static let tunAddress = "10.111.222.2"
    static let virtualDNSBytes: [UInt8] = [10, 111, 222, 1]

    // MARK: Queries

    static func buildQuery(name: String, qtype: UInt16, qclass: UInt16, id: UInt16) -> [UInt8] {
        var b: [UInt8] = []
        func u16(_ v: UInt16) { b.append(UInt8(v >> 8)); b.append(UInt8(v & 0xff)) }
        u16(id); u16(0x0100); u16(1); u16(0); u16(0); u16(0)
        for label in name.split(separator: ".") {
            let bytes = Array(label.utf8)
            b.append(UInt8(bytes.count))
            b += bytes
        }
        b.append(0); u16(qtype); u16(qclass)
        return b
    }

    private static func makeAddr(_ ip: String, port: UInt16 = 53) -> sockaddr_in? {
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return nil }
        return addr
    }

    private static func udpSocket(timeoutMs: Int) -> Int32? {
        let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        var tv = timeval(tv_sec: timeoutMs / 1000, tv_usec: Int32((timeoutMs % 1000) * 1000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        return fd
    }

    private static func send(_ fd: Int32, _ data: [UInt8], to addr: sockaddr_in) {
        var a = addr
        _ = data.withUnsafeBytes { q in
            withUnsafePointer(to: &a) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, q.baseAddress, q.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    /// Sends the query to server:53 and returns the response (nil on timeout).
    static func exchange(server: String, query: [UInt8], timeoutMs: Int) -> [UInt8]? {
        guard query.count >= 12, let addr = makeAddr(server), let fd = udpSocket(timeoutMs: timeoutMs) else { return nil }
        defer { close(fd) }
        send(fd, query, to: addr)
        let cap = 4096
        var buf = [UInt8](repeating: 0, count: cap)
        let n = recv(fd, &buf, cap, 0)
        guard n >= 12, buf[0] == query[0], buf[1] == query[1] else { return nil }
        return Array(buf[0..<n])
    }

    private static func looksLikePihole(_ r: [UInt8]) -> Bool {
        String(decoding: r, as: UTF8.self).lowercased().contains("pi-hole")
    }

    /// True if ip answers CHAOS TXT "version.bind" with "dnsmasq-pi-hole-...".
    static func isPihole(_ ip: String, timeoutMs: Int = 800) -> Bool {
        let q = buildQuery(name: "version.bind", qtype: 16, qclass: 3, id: UInt16.random(in: 1...0xfffe))
        guard let r = exchange(server: ip, query: q, timeoutMs: timeoutMs) else { return false }
        return looksLikePihole(r)
    }

    // MARK: Wi-Fi network scan

    /// IPv4 address and netmask of the Wi-Fi interface (en0), or nil without Wi-Fi.
    static func wifiAddress() -> (ip: String, mask: String)? {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return nil }
        defer { freeifaddrs(ifaddr) }
        for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let ifa = ptr.pointee
            guard String(cString: ifa.ifa_name) == "en0",
                  let sa = ifa.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
                  let nm = ifa.ifa_netmask else { continue }
            return (ipString(sa), ipString(nm))
        }
        return nil
    }

    private static func ipString(_ sa: UnsafeMutablePointer<sockaddr>) -> String {
        sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { ipString($0.pointee.sin_addr) }
    }

    private static func ipString(_ a: in_addr) -> String {
        var addr = a
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN))
        return String(cString: buf)
    }

    private static func toUInt32(_ ip: String) -> UInt32? {
        var a = in_addr()
        guard inet_pton(AF_INET, ip, &a) == 1 else { return nil }
        return UInt32(bigEndian: a.s_addr)
    }

    private static func fromUInt32(_ v: UInt32) -> String {
        ipString(in_addr(s_addr: v.bigEndian))
    }

    /// Looks for a Pi-hole on the subnet (at most a /24): sends the query to every
    /// host from a single socket and waits for the first valid answer.
    static func scan(ip: String, mask: String) -> String? {
        guard let me = toUInt32(ip), var m = toUInt32(mask), let fd = udpSocket(timeoutMs: 200) else { return nil }
        defer { close(fd) }
        if m < 0xFFFF_FF00 { m = 0xFFFF_FF00 }
        let base = me & m
        let hosts = Int(~m) - 1
        guard hosts > 0 else { return nil }
        let id = UInt16.random(in: 1...0xfffe)
        let q = buildQuery(name: "version.bind", qtype: 16, qclass: 3, id: id)

        for round in 0..<2 {                       // two rounds in case a packet is lost
            for i in 1...hosts {
                let cand = base | UInt32(i)
                if cand == me { continue }
                if let a = makeAddr(fromUInt32(cand)) { send(fd, q, to: a) }
                if i % 32 == 0 { usleep(2000) }    // don't flood the ARP queue
            }
            let deadline = Date().addingTimeInterval(round == 0 ? 1.2 : 1.5)
            let cap = 1500
            var buf = [UInt8](repeating: 0, count: cap)
            while Date() < deadline {
                var from = sockaddr_in()
                var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                let n = withUnsafeMutablePointer(to: &from) { fromPtr in
                    fromPtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        buf.withUnsafeMutableBytes { recvfrom(fd, $0.baseAddress, cap, 0, sa, &len) }
                    }
                }
                guard n >= 12 else { continue }
                let r = Array(buf[0..<n])
                if r[0] == UInt8(id >> 8), r[1] == UInt8(id & 0xff), looksLikePihole(r) {
                    return ipString(from.sin_addr)
                }
            }
        }
        return nil
    }

    // MARK: EDNS Client Subnet (the device's real IP for Pi-hole)

    private struct OptRR { let start: Int; let end: Int; let rdlenPos: Int }

    private static func skipName(_ b: [UInt8], _ start: Int) -> Int? {
        var p = start
        while p < b.count {
            let len = Int(b[p])
            if len == 0 { return p + 1 }
            if len & 0xC0 == 0xC0 { return p + 2 }
            p += 1 + len
        }
        return nil
    }

    /// End of the parsed message and the OPT RR (if any).
    private static func parse(_ b: [UInt8]) -> (end: Int, opt: OptRR?)? {
        guard b.count >= 12 else { return nil }
        var p = 12
        for _ in 0..<u16(b, 4) {
            guard let n = skipName(b, p) else { return nil }
            p = n + 4
        }
        let additionalFrom = u16(b, 6) + u16(b, 8)
        let total = additionalFrom + u16(b, 10)
        var opt: OptRR?
        for i in 0..<total {
            let s = p
            guard let n = skipName(b, p), n + 10 <= b.count else { return nil }
            let type = u16(b, n)
            let rdlenPos = n + 8
            p = rdlenPos + 2 + u16(b, rdlenPos)
            guard p <= b.count else { return nil }
            if i >= additionalFrom && type == 41 { opt = OptRR(start: s, end: p, rdlenPos: rdlenPos) }
        }
        return (p, opt)
    }

    static func hasOpt(_ msg: [UInt8]) -> Bool { parse(msg)?.opt != nil }

    /// Query with an ECS option (ip/32), or nil if it cannot be added or is already present.
    static func addECS(_ q: [UInt8], ip: String) -> [UInt8]? {
        guard let pr = parse(q), let v = toUInt32(ip) else { return nil }
        let ecs: [UInt8] = [0, 8, 0, 8, 0, 1, 32, 0,
                            UInt8(v >> 24), UInt8((v >> 16) & 0xff), UInt8((v >> 8) & 0xff), UInt8(v & 0xff)]
        if let opt = pr.opt {
            var o = opt.rdlenPos + 2
            while o + 4 <= opt.end {
                if u16(q, o) == 8 { return nil }   // already carries ECS
                o += 4 + u16(q, o + 2)
            }
            let newLen = u16(q, opt.rdlenPos) + ecs.count
            var r = Array(q[0..<opt.rdlenPos])
            r += [UInt8(newLen >> 8), UInt8(newLen & 0xff)]
            r += q[(opt.rdlenPos + 2)..<opt.end]
            r += ecs
            r += q[opt.end..<pr.end]
            return r
        }
        var r = Array(q[0..<pr.end])
        r += [0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, UInt8(ecs.count)]
        r += ecs
        let ar = u16(r, 10) + 1
        r[10] = UInt8(ar >> 8); r[11] = UInt8(ar & 0xff)
        return r
    }

    /// Removes the OPT RR from a response (for clients that did not send one).
    static func stripOpt(_ resp: [UInt8]) -> [UInt8] {
        guard let pr = parse(resp), let opt = pr.opt else { return resp }
        var r = Array(resp[0..<opt.start]) + Array(resp[opt.end...])
        let ar = u16(r, 10) - 1
        r[10] = UInt8(ar >> 8); r[11] = UInt8(ar & 0xff)
        return r
    }

    // MARK: IPv4/UDP packets

    static func u16(_ b: [UInt8], _ off: Int) -> Int { (Int(b[off]) << 8) | Int(b[off + 1]) }

    static func udpPacket(from src: [UInt8], fromPort: Int, to dst: [UInt8], toPort: Int, payload: [UInt8]) -> [UInt8] {
        let total = 28 + payload.count
        var p = [UInt8](repeating: 0, count: total)
        p[0] = 0x45
        p[2] = UInt8((total >> 8) & 0xff); p[3] = UInt8(total & 0xff)
        p[6] = 0x40; p[8] = 64; p[9] = 17
        p.replaceSubrange(12..<16, with: src)
        p.replaceSubrange(16..<20, with: dst)
        var sum = 0
        for i in stride(from: 0, to: 20, by: 2) { sum += u16(p, i) }
        while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
        let ck = ~sum & 0xffff
        p[10] = UInt8(ck >> 8); p[11] = UInt8(ck & 0xff)
        let udpLen = 8 + payload.count
        p[20] = UInt8((fromPort >> 8) & 0xff); p[21] = UInt8(fromPort & 0xff)
        p[22] = UInt8((toPort >> 8) & 0xff); p[23] = UInt8(toPort & 0xff)
        p[24] = UInt8((udpLen >> 8) & 0xff); p[25] = UInt8(udpLen & 0xff)
        p.replaceSubrange(28..<total, with: payload)
        return p
    }
}
