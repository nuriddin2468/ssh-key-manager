import SwiftUI
import UIKit

@main
struct SSHKeyManagerApp: App {
    @UIApplicationDelegateAdaptor private var delegate: AppDelegate
    @State private var app = AppFolder.open()

    var body: some Scene {
        WindowGroup {
            RootView(session: app.session, pairing: app.pairing)
                .tint(.accent1)
                .task { await app.session.refresh() }
                .modifier(LocksItself(session: app.session))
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
