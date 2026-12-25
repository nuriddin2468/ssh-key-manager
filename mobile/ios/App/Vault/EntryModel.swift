import Foundation
import Observation
import SshkmCore

/// A one-time code and when it ends.
struct ShownCode: Equatable {
    let code: String
    let end: Date
    /// 30 seconds almost everywhere, 60 at a few sites.
    let period: Int

    init(_ otp: OtpCode, at now: Date = .now) {
        code = otp.code
        end = now.addingTimeInterval(TimeInterval(otp.validFor))
        period = otp.validFor > 30 ? 60 : 30
    }

    /// `492 039`: easier to read and type in halves, as on computers.
    var halves: String {
        guard code.count >= 6 else { return code }
        let half = (code.count + 1) / 2
        return "\(code.prefix(half)) \(code.dropFirst(half))"
    }

    func secondsLeft(at now: Date) -> Int { max(0, Int(end.timeIntervalSince(now).rounded(.up))) }
}

/// One entry on screen. Its password is read when the user asks to see it,
/// and dropped when it is hidden, after half a minute, and with the screen;
/// copying reads it again and keeps it nowhere.
@MainActor
@Observable
final class EntryModel {
    private(set) var detail: LoginDetail?
    /// It is no longer in the vault.
    private(set) var gone = false
    /// Only while the user has it shown.
    private(set) var password: String?
    private(set) var code: ShownCode?
    /// Its 2FA secret can't make codes.
    private(set) var codeUnreadable = false
    private(set) var problem: Problem?

    private let id: String
    private let session: VaultSession
    private let hidesAfter: Duration
    /// Reads the password, then waits to hide it.
    private var showing: Task<Void, Never>?

    init(id: String, session: VaultSession, hidesAfter: Duration = .seconds(30)) {
        self.id = id
        self.session = session
        self.hidesAfter = hidesAfter
    }

    /// Reads the entry, at first and after every change saved.
    func load() async {
        do {
            let id = id
            detail = try await session.read { try await $0.login(id) }
            gone = false
            problem = nil
        } catch CoreError.Failed(code: .notFound, _) {
            detail = nil
            gone = true
            hidePassword()
        } catch {
            fail(error)
        }
    }

    /// Shows the password, or hides it. A hide wins over a show still on its
    /// way: the vault may be busy with a save.
    func togglePassword() {
        guard showing == nil else { return hidePassword() }
        showing = Task {
            do {
                let id = id
                let read = try await session.read { try await $0.password(id) }
                guard !Task.isCancelled else { return }
                password = read
                try await Task.sleep(for: hidesAfter)
                hidePassword()
            } catch {
                // Hidden meanwhile: another show may be on its way by now.
                guard !Task.isCancelled else { return }
                fail(error)
                showing = nil
            }
        }
    }

    func hidePassword() {
        showing?.cancel()
        showing = nil
        password = nil
    }

    /// The password, to copy it.
    func readPassword() async -> String? {
        await read { [id] in try await $0.password(id) }
    }

    /// The code valid now, to copy it: the one on screen may just have ended.
    func readCode() async -> String? {
        await read { [id] in try await $0.otpCode(id) }?.code
    }

    /// Keeps the code on screen current until it is cancelled.
    func followCode() async {
        code = nil
        codeUnreadable = false
        guard detail?.login.hasOtp == true else { return }
        defer { code = nil }
        while !Task.isCancelled {
            var pause = Duration.seconds(5)
            do {
                let id = id
                let otp = try await session.read { try await $0.otpCode(id) }
                code = ShownCode(otp)
                // A little longer, so that the next one is really new.
                pause = .seconds(Int(otp.validFor)) + .milliseconds(600)
            } catch CoreError.Failed(code: .parse, _) {
                // It stays so until the entry changes.
                codeUnreadable = true
                return
            } catch {
                code = nil
            }
            try? await Task.sleep(for: pause)
        }
    }

    /// `true` once it is in the recycle bin.
    func trash() async -> Bool {
        let done = await change { [id] in try await $0.trashLogin(id) }
        if done { hidePassword() }
        return done
    }

    /// `true` once it is out of the recycle bin.
    func restore() async -> Bool {
        await change { [id] in try await $0.restoreLogin(id) }
    }

    private func read<T: Sendable>(_ work: @Sendable (any VaultBridge) async throws -> T) async -> T? {
        problem = nil
        do {
            return try await session.read(work)
        } catch {
            fail(error)
            return nil
        }
    }

    private func change(_ work: @Sendable (any VaultBridge) async throws -> Void) async -> Bool {
        problem = nil
        do {
            try await session.change(work)
            return true
        } catch {
            fail(error)
            return false
        }
    }

    /// A lock is no failure: the screen goes with it.
    private func fail(_ error: any Error) {
        if case CoreError.Failed(code: .vaultLocked, _) = error { return }
        problem = Problem(error)
    }
}
