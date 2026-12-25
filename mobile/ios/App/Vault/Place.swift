import Observation

/// Where the user is in the open vault. It stays through a lock: iOS locks
/// the vault each time the app leaves the screen, and the user comes back to
/// what they were doing. It holds no secret but one typed into an unsaved
/// draft.
@MainActor
@Observable
final class Place {
    enum Step: Hashable {
        case entry(String)
        case generator
        case devices
        /// This iPhone, once it isn't one of the user's devices any more.
        case addAgain
        case settings
        case replace
    }

    var path: [Step] = []
    var query = ""
    var filter = LoginFilter.all
    /// The entry being written, new or changed.
    var draft: Draft?
}
