import Foundation
import SshkmCore

@testable import SSHKeyManager

/// A vault without the core: what it does is the test's to say.
actor FakeVault: VaultBridge {
    private var status: VaultStatus
    private var failure: ErrorCode?
    private var listed: [Login] = []
    private var labels: [ProjectLabel] = []
    /// By the entry's id.
    private var notes: [String: String] = [:]
    private var marks: [String: (password: UInt64?, otp: UInt64?)] = [:]
    private var refuses = false
    private(set) var tried: [String] = []
    /// What was saved last, and into which entry (`nil`: a new one).
    private(set) var saved: (id: String?, input: LoginInput)?
    /// Holds the next call that waits for `hold()` until the test lets it go.
    private var held: CheckedContinuation<Void, Never>?
    private var holds = false
    /// Runs once, when the next `info()` has its answer but hasn't given it.
    private var meanwhile: (@Sendable () async -> Void)?
    private var codes: [OtpCode] = []
    /// The device slots by their ids, each with its key.
    private(set) var slots: [String: Data] = [:]
    private var vaultID: String? = "here"
    static let recoveryKey = "AAAA-BBBB-CCCC-DDDD"
    /// Whether its recovery key was made here and isn't saved.
    private(set) var unsaved = false
    private var hasMaster = true

    init(_ status: VaultStatus) { self.status = status }

    func fail(_ code: ErrorCode?) { failure = code }
    func hold() { holds = true }
    func has(_ logins: [Login], projects: [ProjectLabel] = []) {
        listed = logins
        labels = projects
    }
    /// Another program changed the vault's file.
    func refusesToSave() { refuses = true }
    func isInTrash(_ id: String) -> Bool { listed.first { $0.id == id }?.inTrash == true }
    /// A sync brings the entry as another device has it.
    func syncs(_ detail: LoginDetail) {
        listed.removeAll { $0.id == detail.login.id }
        listed.append(detail.login)
        notes[detail.login.id] = detail.notes
        marks[detail.login.id] = (detail.passwordMark, detail.otpMark)
    }
    func gives(_ codes: [OtpCode]) { self.codes = codes }
    func has(slots: [String: Data]) { self.slots = slots }
    /// Its key slots were replaced by new ones, or are gone (`nil`).
    func moved(to id: String?) { vaultID = id }
    /// No master password opens it any more.
    func losesMaster() { hasMaster = false }
    func beforeAnswering(_ work: @escaping @Sendable () async -> Void) { meanwhile = work }
    var waiting: Bool { held != nil }
    func go() {
        holds = false
        held?.resume()
        held = nil
    }

    private func check() throws {
        if let failure { throw CoreError.Failed(code: failure, detail: "made up") }
    }

    /// What needs an open vault.
    private func open() throws {
        guard status == .unlocked else { throw CoreError.Failed(code: .vaultLocked, detail: "made up") }
    }

    private func wait() async {
        if holds { await withCheckedContinuation { held = $0 } }
    }

    private func index(_ id: String) throws -> Int {
        try open()
        try check()
        guard let index = listed.firstIndex(where: { $0.id == id }) else {
            throw CoreError.Failed(code: .notFound, detail: "made up")
        }
        return index
    }

    func info() async throws -> VaultInfo {
        try check()
        let info = VaultInfo(
            status: status, vaultId: vaultID, hasMasterPassword: hasMaster, deviceSlots: slots.keys.sorted()
        )
        if let work = meanwhile {
            meanwhile = nil
            await work()
        }
        return info
    }
    func create(_ master: String) async throws -> String {
        tried.append(master)
        await wait()
        try check()
        status = .unlocked
        unsaved = true
        return Self.recoveryKey
    }
    func isRecoveryKeyUnsaved() throws -> Bool {
        try open()
        return unsaved
    }
    func unsavedRecoveryKey() async throws -> String? {
        await wait()
        try open()
        try check()
        return unsaved ? Self.recoveryKey : nil
    }
    func recoveryKeySaved() throws {
        try check()
        unsaved = false
    }
    func recover(_ recoveryKey: String, _ master: String) throws {
        try check()
        guard recoveryKey == Self.recoveryKey else {
            throw CoreError.Failed(code: .wrongPassphrase, detail: "made up")
        }
        tried.append(master)
        status = .unlocked
        unsaved = false
        hasMaster = true
    }
    func received() -> ReceivedVault? { status == .received ? .made() : nil }
    func discardReceived() { status = .missing }
    func setMasterPassword(_ master: String) throws {
        tried.append(master)
        try check()
        status = .unlocked
    }
    func unlock(_ master: String) async throws {
        tried.append(master)
        await wait()
        try check()
        status = .unlocked
    }
    func unlockWithDevice(_ slot: String, _ key: Data) async throws {
        await wait()
        try check()
        guard let opens = slots[slot] else { throw CoreError.Failed(code: .notFound, detail: "made up") }
        guard opens == key else { throw CoreError.Failed(code: .wrongPassphrase, detail: "made up") }
        status = .unlocked
    }
    func verifyMasterPassword(_ master: String) throws {
        tried.append(master)
        try open()
        try check()
    }
    func verifyDeviceUnlock(_ slot: String, _ key: Data) throws {
        try open()
        try check()
        guard slots[slot] == key else { throw CoreError.Failed(code: .wrongPassphrase, detail: "made up") }
    }
    func enableDeviceUnlock() throws -> DeviceUnlockKey {
        try open()
        try check()
        let new = DeviceUnlockKey(slotId: "slot \(slots.count + 1)", key: Data(repeating: 7, count: 32))
        slots[new.slotId] = new.key
        return new
    }
    func disableDeviceUnlock(_ slot: String) throws {
        try open()
        try check()
        slots[slot] = nil
    }
    func lock() { if status == .unlocked { status = .locked } }

    func logins() throws -> [Login] {
        try open()
        return listed
    }
    func projects() throws -> [ProjectLabel] {
        try open()
        return labels
    }
    func login(_ id: String) throws -> LoginDetail {
        let login = listed[try index(id)]
        return LoginDetail(
            login: login, notes: notes[id] ?? "", passwordChanged: nil, created: nil,
            passwordMark: marks[id]?.password, otpMark: marks[id]?.otp
        )
    }
    func password(_ id: String) async throws -> String {
        await wait()
        return "password of \(listed[try index(id)].title)"
    }
    func otpCode(_ id: String) throws -> OtpCode {
        _ = try index(id)
        return codes.count > 1 ? codes.removeFirst() : codes[0]
    }
    func addLogin(_ input: LoginInput) async throws -> String {
        await wait()
        try open()
        try check()
        saved = (nil, input)
        listed.append(.made(input.title))
        return input.title
    }
    func updateLogin(_ seen: LoginDetail, _ input: LoginInput, restores: Bool) throws {
        guard try login(seen.login.id) == seen, !refuses else {
            throw CoreError.Failed(code: .conflict, detail: "made up")
        }
        saved = (seen.login.id, input)
        if restores { listed[try index(seen.login.id)].inTrash = false }
    }
    func trashLogin(_ id: String) throws { listed[try index(id)].inTrash = true }
    func restoreLogin(_ id: String) throws { listed[try index(id)].inTrash = false }
    func fillIdentities() async throws -> [FillIdentity] {
        await wait()
        try open()
        return listed.filter { !$0.inTrash }.map { FillIdentity(id: $0.id, address: $0.url, username: $0.username) }
    }
    func receiveTestVault() { status = .received }
}

extension ReceivedVault {
    static func made() -> ReceivedVault { ReceivedVault(from: "Laptop", logins: 12, servers: 3) }
}

extension LoginDetail {
    /// `password` and `otp` are the marks of the secrets it has.
    static func made(_ login: Login, notes: String = "", password: UInt64 = 1, otp: UInt64 = 1) -> LoginDetail {
        LoginDetail(
            login: login, notes: notes, passwordChanged: nil, created: nil,
            passwordMark: login.hasPassword ? password : nil, otpMark: login.hasOtp ? otp : nil
        )
    }
}

extension Login {
    /// A made-up entry; its title is its id too.
    static func made(
        _ title: String, username: String = "", url: String = "", kind: EntryKind = .login, host: String? = nil,
        hasPassword: Bool = true, hasOtp: Bool = false, group: String? = nil, inTrash: Bool = false
    ) -> Login {
        Login(
            id: title, title: title, username: username, url: url, kind: kind, host: host, keyFingerprint: nil,
            hasPassword: hasPassword, hasOtp: hasOtp, group: group, inTrash: inTrash, modified: nil
        )
    }
}
