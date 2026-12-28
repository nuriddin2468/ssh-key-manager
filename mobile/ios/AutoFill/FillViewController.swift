import AuthenticationServices
import SshkmCore
import SwiftUI

/// The AutoFill extension: iOS starts it when the user wants a login of the
/// vault in another app or on a website.
final class FillViewController: ASCredentialProviderViewController {
    private var model: FillModel?

    /// The user opened the list from the keyboard.
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        show(FillModel.Request(services: serviceIdentifiers.compactMap(FillService.init)))
    }

    /// The user picked a login that iOS offered. Face ID comes first, for
    /// which iOS shows the sheet.
    override func provideCredentialWithoutUserInteraction(for _: any ASCredentialRequest) {
        extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
    }

    override func prepareInterfaceToProvideCredential(for request: any ASCredentialRequest) {
        let picked = request.credentialIdentity
        show(
            FillModel.Request(
                services: [picked.serviceIdentifier].compactMap(FillService.init), login: picked.recordIdentifier
            )
        )
    }

    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        if let window = view.window, window.gestureRecognizers?.contains(where: { $0 is TouchWatch }) != true {
            window.addGestureRecognizer(TouchWatch())
        }
    }

    override func viewDidDisappear(_ animated: Bool) {
        super.viewDidDisappear(animated)
        model?.cancel()
    }

    private func show(_ request: FillModel.Request) {
        let folder = AppFolder(readIn: AppGroup.folder)
        let model = FillModel(
            request, vault: CoreFillVault(PhoneVault(folder: folder.vault.path)), keys: Keychain(), file: folder.unlock
        ) { [weak self] in self?.end($0) }
        self.model = model

        let screen = UIHostingController(rootView: FillScreen(model: model))
        addChild(screen)
        screen.view.frame = view.bounds
        screen.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        view.addSubview(screen.view)
        screen.didMove(toParent: self)
    }

    private func end(_ values: FillValues?) {
        guard let values else { return extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled)) }
        extensionContext.completeRequest(
            withSelectedCredential: ASPasswordCredential(user: values.username, password: values.password ?? "")
        )
    }
}

extension FillService {
    /// `nil` for what the core has no rules for.
    fileprivate init?(_ service: ASCredentialServiceIdentifier) {
        switch service.type {
        case .domain: self = .domain(name: service.identifier)
        case .URL: self = .url(address: service.identifier)
        default: return nil
        }
    }
}
