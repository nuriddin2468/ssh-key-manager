import Foundation

/// The core's times, as the user reads them.
enum SyncTime {
    /// "5 minutes ago", and "now" for less than a minute, or for a clock that
    /// was ahead. `time`: RFC 3339.
    static func ago(_ time: String?, now: Date = .now) -> String? {
        guard let date = time.flatMap({ try? Date($0, strategy: .iso8601) }) else { return nil }
        let shown = now.timeIntervalSince(date) < 60 ? now : date
        return shown.formatted(.relative(presentation: .named))
    }
}
