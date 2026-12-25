import SshkmCore
import Testing

@testable import SSHKeyManager

/// What the list shows, by filter and search.
struct LoginListTests {
    private let contents = VaultContents(
        logins: [
            .made("db-staging", username: "deploy", kind: .host, host: "db.internal"),
            .made("GitHub", username: "octo-dev@example.com", url: "https://github.com/login", hasOtp: true),
            .made("Mail", username: "me@example.com", group: "Home"),
            .made("Old forum", hasOtp: true, inTrash: true),
        ],
        projects: [
            ProjectLabel(id: "w", name: "Work", color: .teal, logins: ["GitHub", "db-staging"]),
            ProjectLabel(id: "e", name: "Empty", color: .red, logins: []),
        ]
    )

    private func shown(_ filter: LoginFilter, _ query: String = "") -> [String] {
        LoginList(contents, filter: filter, query: query).shown.map(\.title)
    }

    @Test func eachFilterShowsItsEntries() {
        #expect(shown(.all) == ["db-staging", "GitHub", "Mail"])
        #expect(shown(.otp) == ["GitHub"])
        #expect(shown(.project("w")) == ["db-staging", "GitHub"])
        #expect(shown(.project("e")).isEmpty)
        #expect(shown(.group("Home")) == ["Mail"])
        #expect(shown(.trash) == ["Old forum"])
    }

    @Test func thereAreChipsForWhatThereIs() {
        #expect(
            LoginList(contents, filter: .all, query: "").chips
                == [.all, .otp, .project("w"), .project("e"), .group("Home"), .trash]
        )
        let plain = VaultContents(logins: [.made("Mail")])
        #expect(LoginList(plain, filter: .all, query: "").chips == [.all])
    }

    @Test func aFilterWhoseChipIsGoneGivesWayToAll() {
        let list = LoginList(contents, filter: .project("deleted"), query: "")
        #expect(list.filter == .all)
        #expect(list.shown.count == 3)
    }

    /// Its last entry was just restored: the user is still there.
    @Test func anEmptiedRecycleBinStaysTheFilter() {
        let list = LoginList(VaultContents(logins: [.made("Mail")]), filter: .trash, query: "")
        #expect(list.filter == .trash)
        #expect(list.chips == [.all, .trash])
        #expect(list.shown.isEmpty)
    }

    @Test func aSearchLooksForEveryWordAnywhere() {
        #expect(shown(.all, "github") == ["GitHub"])
        #expect(shown(.all, " example OCTO ") == ["GitHub"])
        #expect(shown(.all, "db.internal") == ["db-staging"])
        #expect(shown(.all, "mail nothing").isEmpty)
        #expect(shown(.all, "   ").count == 3)
        #expect(shown(.all, "forum").isEmpty, "the recycle bin is searched on its own")
        #expect(shown(.trash, "forum") == ["Old forum"])
    }
}
