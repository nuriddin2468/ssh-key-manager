import AuthenticationServices
import SshkmCore

extension FillService {
    /// None is left out: that iOS named something at all makes the core ask
    /// where it can't read what.
    init(_ service: ASCredentialServiceIdentifier) {
        switch service.type {
        case .domain: self = .domain(name: service.identifier)
        case .URL: self = .url(address: service.identifier)
        default: self = .unknown
        }
    }
}
