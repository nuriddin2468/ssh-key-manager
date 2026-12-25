import Darwin
import Foundation
import Network
import SshkmCore
import dnssd

/// What is found while the app looks for the user's devices.
enum Found: Equatable {
    /// All that is there now, others' too: the core tells whose each one is.
    case services([FoundService])
    /// iOS doesn't let the app use the local network, or asks the user now.
    case denied
}

/// Finding the user's devices on the network, and being found by them; the
/// tests have a network of their own. Both go on for as long as the stream is
/// read.
protocol Discovery: Sendable {
    /// What is there, each time it changes.
    func look() -> AsyncStream<Found>
    /// Announces this iPhone under all of `names`, on `port`. Says whether
    /// others can find it, each time that changes.
    func announce(_ names: [String], port: UInt16) -> AsyncStream<Bool>
}

/// The system's Bonjour (`docs/ios.md`): the app has no multicast socket of its
/// own, which would need an entitlement from Apple.
struct Bonjour: Discovery {
    /// Also in `NSBonjourServices`, without which iOS lets the app do neither.
    fileprivate static let type = "_sshkm-own._tcp"

    func look() -> AsyncStream<Found> {
        let (stream, told) = AsyncStream.makeStream(of: Found.self, bufferingPolicy: .bufferingNewest(1))
        let search = Search(told)
        told.onTermination = { _ in Task { await search.stop() } }
        Task { await search.start() }
        return stream
    }

    func announce(_ names: [String], port: UInt16) -> AsyncStream<Bool> {
        let (stream, told) = AsyncStream.makeStream(of: Bool.self, bufferingPolicy: .bufferingNewest(1))
        let announcement = Announcement(told)
        told.onTermination = { _ in Task { await announcement.stop() } }
        Task { await announcement.start(names, port) }
        return stream
    }
}

/// Browses, and asks for the port and the addresses of all it finds.
private actor Search {
    /// What Bonjour gives back with its answers. It outlives the questions.
    private final class Asked: Sendable {
        let name: String
        unowned let search: Search

        init(_ name: String, _ search: Search) {
            self.name = name
            self.search = search
        }

        static func at(_ context: UnsafeMutableRawPointer?) -> Asked? {
            context.map { Unmanaged<Asked>.fromOpaque($0).takeUnretainedValue() }
        }
    }

    private struct Service {
        let asked: Asked
        /// First where it is, then the addresses of that host.
        var question: DNSServiceRef?
        var port: UInt16 = 0
        var version: String?
        var addresses: [String] = []
    }

    private let queue = DispatchSerialQueue(label: "dev.sshkeymanager.bonjour.look")
    nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }

    private let told: AsyncStream<Found>.Continuation
    private var browser: NWBrowser?
    private var services: [String: Service] = [:]
    private var stopped = false

    init(_ told: AsyncStream<Found>.Continuation) { self.told = told }

    func start() {
        guard !stopped else { return }
        let browser = NWBrowser(for: .bonjour(type: Bonjour.type, domain: nil), using: .tcp)
        browser.stateUpdateHandler = { state in self.assumeIsolated { $0.browses(state) } }
        browser.browseResultsChangedHandler = { results, _ in
            let found = results.compactMap { result -> [String]? in
                guard case .service(let name, let type, let domain, _) = result.endpoint else { return nil }
                return [name, type, domain]
            }
            self.assumeIsolated { $0.found(found) }
        }
        browser.start(queue: queue)
        self.browser = browser
    }

    func stop() {
        stopped = true
        quit()
    }

    private func quit() {
        browser?.stateUpdateHandler = nil
        browser?.browseResultsChangedHandler = nil
        browser?.cancel()
        browser = nil
        for name in services.keys { drop(name) }
    }

    private func browses(_ state: NWBrowser.State) {
        switch state {
        // It goes on by itself once the user allows it.
        case .waiting(.dns(DNSServiceErrorType(kDNSServiceErr_PolicyDenied))): told.yield(.denied)
        case .ready: tell()
        case .failed:
            quit()
            Task {
                try? await Task.sleep(for: .seconds(1))
                start()
            }
        default: break
        }
    }

    /// `found`: the name, type and domain of each.
    private func found(_ found: [[String]]) {
        let names = Set(found.map { $0[0] })
        for name in services.keys where !names.contains(name) { drop(name) }
        for each in found where services[each[0]] == nil { resolve(each[0], each[1], each[2]) }
        tell()
    }

    private func resolve(_ name: String, _ type: String, _ domain: String) {
        let asked = Asked(name, self)
        services[name] = Service(asked: asked)
        ask(name) { question in
            DNSServiceResolve(
                &question, 0, 0, name, type, domain,
                { _, _, _, error, _, target, port, length, text, context in
                    guard error == kDNSServiceErr_NoError, let target, let asked = Asked.at(context) else { return }
                    let host = String(cString: target)
                    let version = Search.version(length, text)
                    asked.search.assumeIsolated { $0.resolved(asked.name, host, UInt16(bigEndian: port), version) }
                }, Unmanaged.passUnretained(asked).toOpaque()
            )
        }
    }

    private func resolved(_ name: String, _ host: String, _ port: UInt16, _ version: String?) {
        guard let asked = services[name]?.asked else { return }
        services[name]?.port = port
        services[name]?.version = version
        ask(name) { question in
            DNSServiceGetAddrInfo(
                &question, 0, 0, DNSServiceProtocol(kDNSServiceProtocol_IPv4 | kDNSServiceProtocol_IPv6), host,
                { _, flags, _, error, _, address, _, context in
                    guard error == kDNSServiceErr_NoError, let address = Search.text(address),
                        let asked = Asked.at(context)
                    else { return }
                    let isThere = flags & DNSServiceFlags(kDNSServiceFlagsAdd) != 0
                    asked.search.assumeIsolated { $0.heard(asked.name, address, isThere) }
                }, Unmanaged.passUnretained(asked).toOpaque()
            )
        }
    }

    private func heard(_ name: String, _ address: String, _ isThere: Bool) {
        services[name]?.addresses.removeAll { $0 == address }
        if isThere { services[name]?.addresses.append(address) }
        tell()
    }

    /// Asks `question` about a service in place of the one before.
    private func ask(_ name: String, _ question: (inout DNSServiceRef?) -> DNSServiceErrorType) {
        if let before = services[name]?.question { DNSServiceRefDeallocate(before) }
        var asked: DNSServiceRef?
        let error = question(&asked)
        services[name]?.question = asked
        guard error == kDNSServiceErr_NoError, let asked else { return }
        DNSServiceSetDispatchQueue(asked, queue)
    }

    private func drop(_ name: String) {
        if let question = services.removeValue(forKey: name)?.question { DNSServiceRefDeallocate(question) }
    }

    private func tell() {
        let found = services.map { name, service in
            FoundService(name: name, addresses: service.addresses, port: service.port, version: service.version)
        }
        told.yield(.services(found.filter { !$0.addresses.isEmpty }))
    }

    private static func version(_ length: UInt16, _ text: UnsafePointer<UInt8>?) -> String? {
        var size: UInt8 = 0
        guard let value = TXTRecordGetValuePtr(length, text, "v", &size) else { return nil }
        return String(decoding: UnsafeRawBufferPointer(start: value, count: Int(size)), as: UTF8.self)
    }

    /// Without the interface of one that is only for the link: the core takes
    /// none of those.
    private static func text(_ address: UnsafePointer<sockaddr>?) -> String? {
        guard let address else { return nil }
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let failed = getnameinfo(
            address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST
        )
        guard failed == 0 else { return nil }
        let ends: [CChar] = [0, CChar(UInt8(ascii: "%"))]
        return String(decoding: host.prefix { !ends.contains($0) }.map(UInt8.init(bitPattern:)), as: UTF8.self)
    }
}

/// Announces a port the core listens on. `NWListener` would open its own.
private actor Announcement {
    private let queue = DispatchSerialQueue(label: "dev.sshkeymanager.bonjour.announce")
    nonisolated var unownedExecutor: UnownedSerialExecutor { queue.asUnownedSerialExecutor() }

    private let told: AsyncStream<Bool>.Continuation
    private var names: [DNSServiceRef] = []
    /// How many names were asked for, and how many Bonjour refused.
    private var wanted = 0
    private var refused = 0
    private var stopped = false

    /// `v=2`, as computers say it, after its length.
    private static let version: [UInt8] = [3] + Array("v=2".utf8)

    init(_ told: AsyncStream<Bool>.Continuation) { self.told = told }

    func start(_ all: [String], _ port: UInt16) {
        guard !stopped else { return }
        wanted = all.count
        for name in all {
            var made: DNSServiceRef?
            // Under another name nobody would know it.
            let error = DNSServiceRegister(
                &made, DNSServiceFlags(kDNSServiceFlagsNoAutoRename), 0, name, Bonjour.type, nil, nil,
                port.bigEndian, UInt16(Self.version.count), Self.version,
                { _, _, error, _, _, _, context in
                    guard let context else { return }
                    let announcement = Unmanaged<Announcement>.fromOpaque(context).takeUnretainedValue()
                    announcement.assumeIsolated { $0.answered(error == kDNSServiceErr_NoError) }
                }, Unmanaged.passUnretained(self).toOpaque()
            )
            guard error == kDNSServiceErr_NoError, let made else {
                answered(false)
                continue
            }
            names.append(made)
            DNSServiceSetDispatchQueue(made, queue)
        }
    }

    func stop() {
        stopped = true
        for name in names { DNSServiceRefDeallocate(name) }
        names = []
    }

    /// One name is enough to be found.
    private func answered(_ registered: Bool) {
        if registered { return _ = told.yield(true) }
        refused += 1
        if refused >= wanted { told.yield(false) }
    }
}
