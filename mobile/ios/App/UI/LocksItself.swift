import SwiftUI

/// Locks the vault as the app leaves the screen, and on it once nobody has
/// used the app for a while (`Use`).
struct LocksItself: ViewModifier {
    let app: AppModel
    @Environment(\.scenePhase) private var phase

    func body(content: Content) -> some View {
        content
            .onReceive(Use.all) { _ in app.used() }
            .onChange(of: phase, initial: true) { _, phase in
                // iOS stops the app a few seconds after it leaves the screen,
                // so no timer could lock the vault later.
                if phase == .background { app.leave() }
                if phase == .active { app.cameBack() }
            }
            .task(id: phase == .background) {
                if phase != .background { await app.lockWhenIdle() }
            }
    }
}
