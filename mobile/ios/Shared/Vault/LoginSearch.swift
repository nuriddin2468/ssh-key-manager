import SshkmCore

extension [Login] {
    /// Those with every word of the search in their title, user name, website
    /// or server; all of them without one.
    func matching(_ query: String) -> [Login] {
        let words = query.split(whereSeparator: \.isWhitespace)
        if words.isEmpty { return self }
        return filter { login in
            let text = [login.title, login.username, login.url, login.host ?? ""].joined(separator: " ")
            return words.allSatisfy { text.localizedStandardContains($0) }
        }
    }
}
