import SshkmCore

/// How hard a password is to guess, as the core says: zxcvbn's score, 0 to 4.
enum Strength {
    static func of(_ password: String) -> Int {
        Int(passwordStrength(password: password).score)
    }
}
