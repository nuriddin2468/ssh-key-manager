import SwiftUI

/// In front of the vault while the app isn't in front.
struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color.canvas.ignoresSafeArea()
            AppTile()
        }
    }
}
