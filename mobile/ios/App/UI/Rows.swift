import SwiftUI

/// A button of one icon, as large as a finger needs.
struct IconButton: View {
    let label: Text
    let icon: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: icon)
                .foregroundStyle(.accent1)
                // Larger, it would leave the text beside it no room.
                .dynamicTypeSize(...DynamicTypeSize.accessibility1)
                .frame(minWidth: Metric.touch + 4, minHeight: Metric.touch + 4)
                .contentShape(.rect)
        }
        // In a list's row each button takes its own taps with this style.
        .buttonStyle(.borderless)
        .accessibilityLabel(label)
    }
}

/// The first letter of a title, on a tile.
struct Monogram: View {
    let title: String

    var body: some View {
        Text(verbatim: title.first { !$0.isWhitespace }.map { $0.uppercased() } ?? "•")
            .font(.headline)
            .foregroundStyle(.accent1)
            .dynamicTypeSize(...DynamicTypeSize.xxLarge)
            .frame(width: 40, height: 40)
            .background(.canvas, in: .rect(cornerRadius: 10))
            .accessibilityHidden(true)
    }
}

/// A small label beside a title.
struct Badge: View {
    let text: LocalizedStringResource
    let spoken: LocalizedStringResource

    var body: some View {
        Text(plain: text)
            .font(.caption.weight(.medium))
            .foregroundStyle(.badgeInk)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(.badge, in: .rect(cornerRadius: 5))
            .accessibilityLabel(Text(plain: spoken))
    }
}

/// One of the filters over a list. The chosen one has an accent edge and
/// bold text; a filled one would swallow a project's dot.
struct FilterChip: View {
    let title: Text
    var dot: Color?
    let chosen: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 6) {
                if let dot { Circle().fill(dot).frame(width: 10, height: 10) }
                title
                    .fontWeight(chosen ? .semibold : .regular)
                    .foregroundStyle(chosen ? .accent1 : .fg)
                    .lineLimit(1)
            }
            .font(.subheadline)
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
            .background(.card, in: .capsule)
            .overlay { Capsule().strokeBorder(chosen ? .accent1 : .faint, lineWidth: chosen ? 2 : 1) }
            .frame(minHeight: Metric.touch)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }
}

/// One of a few to choose from. None is chosen until the user does.
struct ChoiceRow: View {
    let title: LocalizedStringResource
    var note: String?
    let chosen: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Image(systemName: chosen ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle(chosen ? .accent1 : .faint)
                    .dynamicTypeSize(...DynamicTypeSize.accessibility1)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(plain: title).foregroundStyle(.fg)
                    if let note { Text(verbatim: note).font(.subheadline).foregroundStyle(.muted) }
                }
                .multilineTextAlignment(.leading)
            }
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, minHeight: Metric.touch, alignment: .leading)
            .contentShape(.rect)
        }
        // In a list's row each button takes its own taps with this style.
        .buttonStyle(.borderless)
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }
}

/// A field to read, in a list: its label, its value, a line under it, and
/// its buttons. With the largest text the buttons go under the value.
struct FieldRow<Value: View, Buttons: View>: View {
    let label: LocalizedStringResource
    var note: Text?
    @ViewBuilder let value: Value
    @ViewBuilder let buttons: Buttons
    @Environment(\.dynamicTypeSize) private var size

    var body: some View {
        let layout =
            size.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 0)) : AnyLayout(HStackLayout(spacing: 0))
        layout {
            VStack(alignment: .leading, spacing: 2) {
                Text(plain: label).font(.footnote).foregroundStyle(.muted)
                value.foregroundStyle(.fg)
                note?.font(.footnote).foregroundStyle(.muted)
            }
            .padding(.vertical, 6)
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityElement(children: .combine)
            // Their icons, not their edges, line up with the row's.
            HStack(spacing: 0) { buttons }.padding(size.isAccessibilitySize ? .leading : .trailing, -12)
        }
        .frame(minHeight: 56)
        .listRowInsets(EdgeInsets(top: 0, leading: 16, bottom: 0, trailing: 16))
        .listRowBackground(Color.card)
    }
}

extension FieldRow where Buttons == EmptyView {
    init(label: LocalizedStringResource, note: Text? = nil, @ViewBuilder value: () -> Value) {
        self.init(label: label, note: note, value: value) { EmptyView() }
    }
}

/// A secret the user asked to see: dots before that, and while the screen is
/// recorded or mirrored. iOS lets no app forbid a screenshot.
struct SecretText: View {
    /// `nil` while it isn't shown.
    let text: String?
    /// What VoiceOver says for it, if not the text.
    var spoken: String?
    var font = Font.body.monospaced()
    @Environment(\.isSceneCaptured) private var captured

    var body: some View {
        if let text, !captured {
            Text(verbatim: text)
                .font(font)
                .asWritten()
                .accessibilityLabel(Text(verbatim: spoken ?? text))
        } else {
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: "••••••••••••").accessibilityLabel("Hidden")
                if text != nil {
                    Text("Hidden while the screen is recorded or shared")
                        .font(.footnote)
                        .foregroundStyle(.muted)
                }
            }
        }
    }
}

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

extension View {
    /// Text that is read letter by letter: a line that breaks in a word gets no
    /// hyphen, which would look like a part of it.
    func asWritten() -> some View { typesettingLanguage(Locale.Language(identifier: "zxx")) }
}
