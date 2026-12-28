import SwiftUI
import UIKit

@main
struct SSHKeyManagerApp: App {
    @UIApplicationDelegateAdaptor private var delegate: AppDelegate
    @State private var app = AppModel.own()

    var body: some Scene {
        WindowGroup {
            RootView(app: app)
                .tint(.accent1)
                .toggleStyle(AppSwitch())
                .task { await app.home.session.refresh() }
                .modifier(LocksItself(app: app))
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
