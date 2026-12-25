import Foundation

/// The core's times, as the user reads them.
enum SyncTime {
    /// "5 minutes ago", and "now" for less than a minute, or for a clock that
    /// was ahead. `time`: RFC 3339.
    static func ago(_ time: String?, now: Date = .now) -> String? {
        guard let date = time.flatMap(date) else { return nil }
        let shown = now.timeIntervalSince(date) < 60 ? now : date
        return shown.formatted(.relative(presentation: .named))
    }

    /// "3 May 2026".
    static func day(_ time: String) -> String? {
        date(time)?.formatted(.dateTime.day().month().year())
    }

    private static func date(_ time: String) -> Date? { try? Date(time, strategy: .iso8601) }
}
