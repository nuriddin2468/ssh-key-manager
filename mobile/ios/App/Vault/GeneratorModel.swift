import Observation
import SshkmCore

/// The password generator: the core's, with the desktop app's defaults. A
/// new password is made at once and whenever an option changes; the core
/// answers in well under a millisecond.
@MainActor
@Observable
final class GeneratorModel {
    static let lengths = 8...64

    var options = PasswordOptions() { didSet { generate() } }
    /// `nil` when the options can't make one.
    private(set) var password: String?
    /// zxcvbn's score, 0 to 4.
    private(set) var score = 0
    private(set) var problem: Problem?

    init() { generate() }

    func generate() {
        do {
            let made = try generatePassword(options: options)
            password = made
            score = Strength.of(made)
            problem = nil
        } catch CoreError.Failed(code: .invalidInput, _) {
            password = nil
            problem = .noSuchPassword
        } catch {
            password = nil
            problem = Problem(error)
        }
    }
}
