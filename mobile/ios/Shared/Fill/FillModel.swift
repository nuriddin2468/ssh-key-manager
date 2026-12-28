import Foundation
import Observation
import SshkmCore
import os

/// One time the user fills a login from the vault, in the AutoFill extension:
/// Face ID opens the vault, a login is picked, and the vault goes out of
/// memory. It is opened anew each time, and nothing is written.
///
/// The master password is no way in here: anyone could show a sheet that looks
/// like this one, and other apps' keyboards can't be kept out of it. So the
/// user learns to type it in the app alone.
@MainActor
@Observable
final class FillModel {
    /// What iOS wants of the vault, for a page or an app (`FillService`).
    struct Request {
        var services: [FillService]
        /// The login the user picked among those iOS offers. Without one they
        /// choose here.
        var login: String?
    }

    enum State: Equatable {
        /// Until Face ID has opened the vault, and while the login is on its way.
        case working
        case choosing(FillChoice)
        case stopped(FillStop)
    }

    /// The login is saved for another site, or the app can't read for which one
    /// it is wanted.
    struct Question: Equatable {
        var login: String
        var title: String
        /// `nil` if it can't be read.
        var host: String?
        /// Empty if it is saved for none.
        var savedFor: String
    }

    private(set) var state = State.working
    private(set) var question: Question?

    private let request: Request
    private let vault: any FillVault
    private let keys: any DeviceKeys
    private let file: UnlockFile
    private let now: () -> Moment
    /// How much more memory iOS lets the extension take; `nil` if it doesn't say.
    private let room: () -> UInt64?
    /// Lets this much time pass.
    private let rest: @MainActor (TimeInterval) async -> Void
    /// Gives iOS the login, or nothing. The sheet goes.
    private let finish: (FillValues?) -> Void
    /// The sheet is gone, or about to: what is still on its way opens nothing.
    private var ended = false
    private var lastUse: TimeInterval
    /// Runs while the vault is open, whatever the sheet shows.
    private var watch: Task<Void, Never>?

    /// After this long without a touch the sheet goes, and the vault with it:
    /// what the app does by default (`LockAfter`).
    static let idle: TimeInterval = 60

    init(
        _ request: Request, vault: any FillVault, keys: any DeviceKeys, file: UnlockFile,
        now: @escaping () -> Moment = Moment.now, room: @escaping () -> UInt64? = FillModel.room,
        rest: @escaping @MainActor (TimeInterval) async -> Void = { try? await Task.sleep(for: .seconds($0)) },
        finish: @escaping (FillValues?) -> Void
    ) {
        self.request = request
        self.vault = vault
        self.keys = keys
        self.file = file
        self.now = now
        self.room = room
        self.rest = rest
        self.finish = finish
        lastUse = now().uptime
    }

    /// Opens the vault, and goes on to what iOS wants of it.
    func start() async {
        guard !ended else { return }
        state = .working
        do {
            try await open()
            if ended { return await lock().value }
            watchUse()
            if let login = request.login { try await pick(login) } else { try await choose() }
        } catch {
            stop(error)
        }
    }

    /// The user picked this login.
    func picked(_ id: String) async {
        guard case .choosing = state, question == nil, !ended else { return }
        do { try await pick(id) } catch { stop(error) }
    }

    /// Fills the login the question is about: the user is sure.
    func fillAnyway() async {
        guard let question, !ended else { return }
        self.question = nil
        do { try await fill(question.login, confirmed: true) } catch { stop(error) }
    }

    /// Back to the list, or out if there was none.
    func dontFill() {
        question = nil
        if state == .working { cancel() }
    }

    /// The user is done, or the app under the sheet left the screen.
    func cancel() {
        guard !ended else { return }
        ended = true
        question = nil
        state = .working
        lock()
        finish(nil)
    }

    func used() {
        lastUse = now().uptime
    }

    /// The vault is open from here on, until `lock`.
    private func watchUse() {
        used()
        watch?.cancel()
        watch = Task { [weak self, rest] in
            while !Task.isCancelled, let left = self?.endIfIdle() { await rest(min(left, 5)) }
        }
    }

    /// The vault goes out of memory.
    @discardableResult
    private func lock() -> Task<Void, Never> {
        watch?.cancel()
        watch = nil
        return Task { [vault] in await vault.lock() }
    }

    /// Ends if nobody has used the sheet for a while, and says when to look
    /// again.
    func endIfIdle() -> TimeInterval {
        let left = lastUse + Self.idle - now().uptime
        if left > 0 { return left }
        cancel()
        return Self.idle
    }

    private func open() async throws {
        let info = try await vault.info()
        guard info.status == .locked || info.status == .unlocked, let id = info.vaultId else { throw FillStop.noVault }
        let record = try file.load()
        let biometry = keys.biometry()
        let status = record.status(of: id, biometry, now())
        guard status == .ready, let link = record.link(of: id) else { throw FillStop(status, biometry) }
        guard info.deviceSlots.contains(link.slot) else { throw FillStop(.gone, biometry) }
        if let room = room(), try await vault.openingMemory() > room { throw FillStop.tooLarge }

        do {
            var key = try await keys.key(of: id, DevicePrompt(reason: String(localized: "Unlock the vault")))
            defer { key.resetBytes(in: key.startIndex..<key.endIndex) }
            if ended { return }
            try await open(link.slot, key)
        } catch DeviceKeyError.gone {
            throw FillStop(keys.biometry()?.enrolment == link.enrolment ? .gone : .changed, biometry)
        }
    }

    /// The vault is two files, and the app may write both between the moments
    /// the core reads them here. Read again, they go together.
    private func open(_ slot: String, _ key: Data) async throws {
        var again = 2
        while true {
            do {
                return try await vault.unlockWithDevice(slot, key)
            } catch CoreError.Failed(let code, _) where code == .notFound || code == .wrongPassphrase {
                let isThere = try await vault.info().deviceSlots.contains(slot)
                guard isThere, again > 0 else { throw DeviceKeyError.gone }
                again -= 1
            }
        }
    }

    /// `missing`: the login the user picked is no longer in the vault.
    private func choose(missing: Bool = false) async throws {
        let matches = try await vault.matches(request.services)
        let logins = try await vault.logins().filter { $0.kind == .login && !$0.inTrash }
        if ended { return }
        state = .choosing(FillChoice(matches, logins, missing: missing))
    }

    private func pick(_ id: String) async throws {
        do {
            switch try await vault.check(id, request.services) {
            case .allowed, .askApp: try await fill(id, confirmed: false)
            case .askSite(let savedFor):
                let host = try await vault.matches(request.services).host
                let title = try await vault.logins().first { $0.id == id }?.title ?? ""
                if !ended { question = Question(login: id, title: title, host: host, savedFor: savedFor) }
            case .refused:
                throw FillStop.insecure(try await vault.matches(request.services).host ?? "")
            }
        } catch CoreError.Failed(.notFound, _) {
            try await choose(missing: true)
        }
    }

    private func fill(_ id: String, confirmed: Bool) async throws {
        let values = try await vault.fill(id, request.services, confirmed: confirmed)
        guard !values.username.isEmpty || values.password?.isEmpty == false else { throw FillStop.nothingInIt }
        guard !ended else { return }
        ended = true
        state = .working
        // First, as iOS may stop the extension once it has the login.
        await lock().value
        finish(values)
    }

    private func stop(_ error: any Error) {
        guard !ended else { return }
        // The user turned Face ID's question down, and with it the fill.
        if error as? DeviceKeyError == .cancelled { return cancel() }
        question = nil
        state = .stopped(error as? FillStop ?? .failed(Problem(error)))
        lock()
    }

    /// iOS says nothing in the simulator, where it has no limit.
    nonisolated static func room() -> UInt64? {
        let left = os_proc_available_memory()
        return left > 0 ? UInt64(left) : nil
    }
}

/// The logins to choose from.
struct FillChoice: Equatable {
    /// Whom they are for, if iOS said so.
    let host: String?
    /// Those that belong there, the closest first.
    let suggested: [Login]
    let others: [Login]
    /// The login the user picked is no longer in the vault.
    let missing: Bool

    init(_ matches: ServiceMatches, _ logins: [Login], missing: Bool = false) {
        let byId = Dictionary(logins.map { ($0.id, $0) }) { first, _ in first }
        suggested = matches.offers.compactMap { byId[$0.id] }
        let ids = Set(suggested.map(\.id))
        others = logins.filter { !ids.contains($0.id) }
        host = matches.host
        self.missing = missing
    }
}
