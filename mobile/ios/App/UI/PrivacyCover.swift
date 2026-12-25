import SwiftUI
import UIKit

/// Covers the app while it isn't in front: the app switcher keeps a picture
/// of the app as it was when it left the screen, and gets this instead of
/// the vault. It is a window of its own, over sheets, alerts and menus, which
/// lie above the app's own screens.
final class SceneDelegate: NSObject, UIWindowSceneDelegate {
    private var cover: UIWindow?

    #if DEBUG
        /// Stands in for a recording, which the Simulator can't tell of, where
        /// UIKit tells of one: secrets should hide.
        func scene(_ scene: UIScene, willConnectTo _: UISceneSession, options _: UIScene.ConnectionOptions) {
            guard UserDefaults.standard.bool(forKey: "test-captured") else { return }
            (scene as? UIWindowScene)?.traitOverrides.sceneCaptureState = .active
        }
    #endif

    func sceneWillResignActive(_ scene: UIScene) {
        guard let scene = scene as? UIWindowScene else { return }
        let window = cover ?? Self.cover(of: scene)
        cover = window
        window.isHidden = false
        window.layoutIfNeeded()
    }

    func sceneDidBecomeActive(_: UIScene) {
        cover?.isHidden = true
    }

    private static func cover(of scene: UIWindowScene) -> UIWindow {
        let window = UIWindow(windowScene: scene)
        window.windowLevel = .alert + 1
        window.rootViewController = UIHostingController(rootView: PrivacyCover())
        return window
    }
}

private struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Color.canvas.ignoresSafeArea()
            AppTile()
        }
    }
}
