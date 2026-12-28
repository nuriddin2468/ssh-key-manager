import SwiftUI

/// A ring that empties until the next one-time code.
struct Countdown: View {
    let code: ShownCode

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let left = code.secondsLeft(at: context.date)
            ZStack {
                Circle().stroke(.faint.opacity(0.35), lineWidth: 3)
                Circle()
                    .trim(from: 0, to: min(1, Double(left) / Double(code.period)))
                    .stroke(left <= 5 ? .critical : .accent1, style: StrokeStyle(lineWidth: 3, lineCap: .round))
                    .rotationEffect(.degrees(-90))
            }
            .frame(width: 22, height: 22)
            .frame(width: Metric.touch, height: Metric.touch)
            .accessibilityElement()
            .accessibilityLabel("New code in \(left) seconds")
        }
    }
}
