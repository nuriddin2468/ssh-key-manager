import Darwin
import SshkmCore

/// The networks this iPhone is in with other devices: its Wi-Fi, its hotspot,
/// a cable. Never the mobile network or a VPN, which have no neighbours.
enum LocalNetworks {
    static func current() -> [LocalNetwork] {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return [] }
        defer { freeifaddrs(first) }
        return sequence(first: first, next: \.pointee.ifa_next).compactMap { entry in
            guard isShared(entry.pointee.ifa_flags), let address = entry.pointee.ifa_addr,
                let mask = entry.pointee.ifa_netmask
            else { return nil }
            return network(address, mask)
        }
    }

    static func isShared(_ flags: UInt32) -> Bool {
        let wanted = UInt32(IFF_UP | IFF_RUNNING | IFF_BROADCAST)
        return flags & wanted == wanted && flags & UInt32(IFF_LOOPBACK | IFF_POINTOPOINT) == 0
    }

    private static func network(
        _ address: UnsafeMutablePointer<sockaddr>, _ mask: UnsafeMutablePointer<sockaddr>
    ) -> LocalNetwork? {
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            let bits = mask.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr }
            return address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                var ip = $0.pointee.sin_addr
                return text(AF_INET, &ip).map { LocalNetwork(address: $0, prefix: UInt8(bits.nonzeroBitCount)) }
            }
        case AF_INET6:
            let bits = mask.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                withUnsafeBytes(of: $0.pointee.sin6_addr) { $0.reduce(0) { $0 + $1.nonzeroBitCount } }
            }
            return address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) {
                var ip = $0.pointee.sin6_addr
                return text(AF_INET6, &ip).map { LocalNetwork(address: $0, prefix: UInt8(bits)) }
            }
        default:
            return nil
        }
    }

    private static func text(_ family: Int32, _ ip: UnsafeRawPointer) -> String? {
        var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return inet_ntop(family, ip, &text, socklen_t(text.count)).map { String(cString: $0) }
    }
}
