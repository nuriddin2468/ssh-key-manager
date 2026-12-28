import SshkmCore
import SwiftUI

/// An entry in a list: its title, and whose it is.
struct LoginRow: View {
    let login: Login
    /// What the login is saved for, where the user picks one to fill: that
    /// decides, so it is there beside a user name too.
    var site: String?
    // The core has an `Environment` too.
    @SwiftUI.Environment(\.dynamicTypeSize) private var size

    var body: some View {
        let large = size.isAccessibilitySize
        HStack(spacing: 12) {
            // The largest text needs the room.
            if !large { Monogram(title: login.title) }
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: login.title).foregroundStyle(.fg)
                Group {
                    if let site {
                        if !login.username.isEmpty { Text(verbatim: login.username) }
                        // Of a long name the end stays, as in the title.
                        if !site.isEmpty { Text(verbatim: site).truncationMode(.head) }
                    } else if let subtitle = login.subtitle {
                        subtitle
                    }
                }
                .font(.subheadline).foregroundStyle(.muted)
                if large { badge }
            }
            .lineLimit(large ? 3 : 1)
            .asWritten()
            Spacer(minLength: 0)
            if !large { badge }
        }
        // From the text on, not from under the tile.
        .alignmentGuide(.listRowSeparatorLeading) { $0[.leading] + (large ? 0 : 52) }
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder private var badge: some View {
        if login.hasOtp { Badge(text: "2FA", spoken: "Has a 2FA code") }
    }
}

extension Login {
    /// The second line of an entry: what it opens, or whose it is.
    var subtitle: Text? {
        switch kind {
        case .host: Text(plain: "Server password · \(host ?? "")")
        case .key: Text("Key passphrase")
        case .login: username.isEmpty ? (url.isEmpty ? nil : Text(verbatim: url)) : Text(verbatim: username)
        }
    }
}

/// Why a list is empty.
struct EmptyNote: View {
    private let text: LocalizedStringResource

    init(_ text: LocalizedStringResource) { self.text = text }

    var body: some View {
        Text(plain: text)
            .foregroundStyle(.muted)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 32)
    }
}
