import SwiftUI
import UIKit

@main
struct SSHKeyManagerApp: App {
    @UIApplicationDelegateAdaptor private var delegate: AppDelegate
    @Environment(\.scenePhase) private var phase
    @State private var session = VaultSession(vault: AppFolder.vault())

    var body: some Scene {
        WindowGroup {
            RootView(session: session)
                .tint(.accent1)
                .task { await session.refresh() }
        }
        .onChange(of: phase) { _, phase in
            // iOS stops the app a few seconds after it leaves the screen, so
            // no timer could lock the vault later.
            if phase == .background { session.lockInBackground() }
        }
    }
}

final class AppDelegate: NSObject, UIApplicationDelegate {
    /// No keyboards of other apps, anywhere in the app: the whole app is a
    /// vault, and such a keyboard sees what is typed.
    func application(
        _ application: UIApplication,
        shouldAllowExtensionPointIdentifier identifier: UIApplication.ExtensionPointIdentifier
    ) -> Bool {
        identifier != .keyboard
    }

    func application(
        _ application: UIApplication,
        configurationForConnecting session: UISceneSession,
        options: UIScene.ConnectionOptions
    ) -> UISceneConfiguration {
        let configuration = UISceneConfiguration(name: nil, sessionRole: session.role)
        configuration.delegateClass = SceneDelegate.self
        return configuration
    }
}
