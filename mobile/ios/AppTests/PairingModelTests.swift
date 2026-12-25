import Foundation
import SshkmCore
import Testing

@testable import SSHKeyManager

/// Getting the vault from a computer, as the app's user sees it.
@MainActor
struct PairingModelTests {
    /// A clock that only pauses move, and what is over the app.
    private final class World {
        var now: TimeInterval = 100
        /// How many pauses iOS's question stays for.
        var covered = 0
        var pauses = 0
        var received = 0
    }

    private let world = World()

    private func model(_ computer: FakeComputer) -> PairingModel {
        PairingModel(
            bridge: computer, now: { world.now },
            pause: {
                world.now += Double($0.components.seconds) + 0.3
                world.pauses += 1
                if world.covered > 0 { world.covered -= 1 }
                await Task.yield()
            },
            isCovered: { world.covered > 0 }, received: { world.received += 1 }
        )
    }

    private func until(_ reached: () -> Bool) async {
        for _ in 0..<500 where !reached() { try? await Task.sleep(for: .milliseconds(10)) }
        #expect(reached())
    }

    private func isTalking(_ model: PairingModel) -> Bool {
        if case .talking = model.state { true } else { false }
    }

    @Test func aVaultComesOnceBothSaidYes() async {
        let computer = FakeComputer { ui in
            ui.show(peer: "Laptop", step: .compare(code: "123456"))
            guard FakeComputer.answer(ui) == .matches else { return .failed(reason: .declined) }
            ui.show(peer: "Laptop", step: .waiting(code: "123456"))
            ui.show(peer: "Laptop", step: .approving)
            ui.show(peer: "Laptop", step: .transfer(done: 1, total: 2))
            return .received(computer: "Laptop")
        }
        let model = model(computer)
        model.scan()
        model.found("add")
        #expect(model.state == .talking(.init(step: .connecting)))
        await until { model.state == .talking(.init(computer: "Laptop", step: .compare(code: "123456"))) }

        model.compared(true)
        // Until the core goes on, no second answer.
        #expect(model.state == .talking(.init(computer: "Laptop", step: .compare(code: "123456"), answered: true)))
        await until { world.received == 1 }
        await until { model.state == .steps }
        #expect(computer.tries == 1)
    }

    @Test func codesThatDifferEndIt() async {
        let model = model(
            FakeComputer { ui in
                ui.show(peer: "Laptop", step: .compare(code: "123456"))
                return .failed(reason: FakeComputer.answer(ui) == .differs ? .declined : .broken)
            }
        )
        model.scan()
        model.found("add")
        await until { model.state == .talking(.init(computer: "Laptop", step: .compare(code: "123456"))) }
        model.compared(false)
        await until { model.state == .failed(.pairing(.declined)) }
        #expect(world.received == 0)
        model.scan()
        #expect(model.state == .scanning(nil))
    }

    @Test func onlyAComputersOwnCodeIsTaken() {
        let computer = FakeComputer { _ in .failed(reason: .broken) }
        let model = model(computer)
        model.found("add")
        #expect(model.state == .steps, "the camera isn't on")
        model.scan()
        model.found("https://example.com")
        #expect(model.state == .scanning(.notACode))
        model.found("newer")
        #expect(model.state == .scanning(.newerCode))
        model.found("join")
        #expect(model.state == .scanning(.pairing(.joinCode)))
        #expect(computer.tries == 0)
    }

    /// iOS refuses the first connection while it asks about the local network.
    @Test func aConnectionWaitsForTheUsersAnswerAboutTheNetwork() async {
        world.covered = 60
        let computer = FakeComputer(
            { _ in .failed(reason: .notReached) }, { _ in .failed(reason: .notReached) },
            { _ in .received(computer: "Laptop") }
        )
        let model = model(computer)
        model.scan()
        model.found("add")
        await until { world.received == 1 }
        #expect(world.pauses >= 60)
        #expect(computer.tries == 3)
    }

    @Test func aComputerThatDoesntAnswerIsGivenUp() async {
        let computer = FakeComputer { _ in .failed(reason: .notReached) }
        let model = model(computer)
        model.scan()
        model.found("add")
        await until { model.state == .failed(.pairing(.notReached)) }
        #expect((2...10).contains(computer.tries))

        // Any other end is the end.
        let closed = FakeComputer { _ in .failed(reason: .codeClosed) }
        let another = self.model(closed)
        another.scan()
        another.found("add")
        await until { another.state == .failed(.pairing(.codeClosed)) }
        #expect(closed.tries == 1)
    }

    @Test func cancellingGoesBackAtOnceAndTheNextOneWaits() async {
        let computer = FakeComputer(
            { ui in
                ui.show(peer: "Laptop", step: .compare(code: "111111"))
                return .failed(reason: FakeComputer.answer(ui) == .cancel ? .cancelled : .broken)
            },
            { ui in
                ui.show(peer: "Desktop", step: .compare(code: "222222"))
                return .failed(reason: FakeComputer.answer(ui) == .matches ? .timedOut : .broken)
            }
        )
        let model = model(computer)
        model.scan()
        model.found("add")
        await until { model.state == .talking(.init(computer: "Laptop", step: .compare(code: "111111"))) }
        model.cancel()
        #expect(model.state == .steps)
        #expect(computer.cancels == 1)

        // The end of the first says nothing about the second.
        model.scan()
        model.found("add")
        await until { model.state == .talking(.init(computer: "Desktop", step: .compare(code: "222222"))) }
        model.compared(true)
        await until { model.state == .failed(.pairing(.timedOut)) }
    }

    /// The user cancelled as the vault came: it is there all the same.
    @Test func aVaultThatCameIsShownEvenIfCancelled() async {
        let model = model(
            FakeComputer { ui in
                ui.show(peer: "Laptop", step: .approving)
                _ = FakeComputer.answer(ui)
                return .received(computer: "Laptop")
            }
        )
        model.scan()
        model.found("add")
        await until { model.state == .talking(.init(computer: "Laptop", step: .approving)) }
        model.cancel()
        await until { world.received == 1 }
        #expect(model.state == .steps)
    }

    @Test func aKeyThatCantBeReadIsSaid() async {
        let model = model(FakeComputer { _ in throw DeviceKeychain.Failure(status: errSecInteractionNotAllowed) })
        model.scan()
        model.found("add")
        await until { model.state == .failed(.deviceKey) }
    }
}
