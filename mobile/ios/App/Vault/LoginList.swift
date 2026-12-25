import SshkmCore

/// What the open vault holds, as the list shows it. No secret is in it.
struct VaultContents: Equatable {
    /// Every entry, the recycle bin's included, sorted by title.
    var logins: [Login] = []
    var projects: [ProjectLabel] = []
}

/// Which entries the list shows.
enum LoginFilter: Hashable {
    case all
    /// Those with a one-time code.
    case otp
    case project(String)
    /// A folder of a KeePass file; vaults made by the app have none.
    case group(String)
    case trash
}

/// The list of entries for a filter and a search, by Android's rules
/// (logins/LoginsViewModel.kt).
struct LoginList {
    /// The filters there are chips for: a kind that would be empty has none,
    /// but the recycle bin stays while it is the filter, to show it emptied.
    let chips: [LoginFilter]
    /// The filter asked for, or all if its chip is gone (its project or last
    /// entry with a code): the list would be empty with no way out.
    let filter: LoginFilter
    let shown: [Login]

    init(_ contents: VaultContents, filter asked: LoginFilter, query: String) {
        let here = contents.logins.filter { !$0.inTrash }
        var chips = [LoginFilter.all]
        if here.contains(where: \.hasOtp) { chips.append(.otp) }
        chips += contents.projects.map { .project($0.id) }
        chips += Set(here.compactMap(\.group)).sorted().map { .group($0) }
        if here.count < contents.logins.count || asked == .trash { chips.append(.trash) }
        let filter = chips.contains(asked) ? asked : .all

        let filtered =
            switch filter {
            case .all: here
            case .otp: here.filter(\.hasOtp)
            case .project(let id):
                here.filter(among: Set(contents.projects.first { $0.id == id }?.logins ?? []))
            case .group(let path): here.filter { $0.group == path }
            case .trash: contents.logins.filter(\.inTrash)
            }
        let words = query.split(whereSeparator: \.isWhitespace)
        shown =
            words.isEmpty
            ? filtered
            : filtered.filter { login in
                let text = [login.title, login.username, login.url, login.host ?? ""].joined(separator: " ")
                return words.allSatisfy { text.localizedStandardContains($0) }
            }
        self.chips = chips
        self.filter = filter
    }
}

extension [Login] {
    fileprivate func filter(among ids: Set<String>) -> [Login] { filter { ids.contains($0.id) } }
}
