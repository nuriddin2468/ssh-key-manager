import SwiftUI

/// The app's icon over a form.
struct AppTile: View {
    var body: some View {
        Image(.appTile)
            .resizable()
            .frame(width: 64, height: 64)
            .clipShape(.rect(cornerRadius: 15, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// A screen of one form: the tile, a heading, and what is under it. It
/// scrolls when the keyboard or large text leaves no room.
struct FormScreen<Content: View>: View {
    let title: LocalizedStringResource
    let text: LocalizedStringResource
    /// Without it more of a long form is on the screen.
    var showsTile = true
    @ViewBuilder let content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if showsTile { AppTile() }
                VStack(alignment: .leading, spacing: 8) {
                    Text(plain: title)
                        .font(.title2.bold())
                        .foregroundStyle(.fg)
                        .accessibilityAddTraits(.isHeader)
                    Text(plain: text)
                        .foregroundStyle(.muted)
                }
                content
            }
            .frame(maxWidth: Metric.content, alignment: .leading)
            .padding(.horizontal, 20)
            .padding(.vertical, 24)
            .frame(maxWidth: .infinity)
        }
        .scrollBounceBehavior(.basedOnSize)
        .scrollDismissesKeyboard(.interactively)
        .background(.canvas)
        // What scrolls away goes behind this, not behind the clock.
        .safeAreaInset(edge: .top, spacing: 0) {
            Color.clear.frame(height: 0).background(.canvas)
        }
    }
}

/// What belongs together in a form: a heading, a card, and a word under it.
struct FormCard<Content: View>: View {
    var title: LocalizedStringResource?
    var note: LocalizedStringResource?
    @ViewBuilder let content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let title {
                Text(plain: title).font(.headline).foregroundStyle(.fg).accessibilityAddTraits(.isHeader)
            }
            VStack(alignment: .leading, spacing: 12) { content }
                .padding(16)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(.card, in: .rect(cornerRadius: Metric.corner))
            if let note { Text(plain: note).font(.footnote).foregroundStyle(.muted) }
        }
    }
}

/// How strong a new password is: four bars and the word for it, so that
/// colour isn't the only sign.
struct StrengthMeter: View {
    /// zxcvbn's score, 0 to 4.
    let score: Int
    /// What helps a weak one.
    var advice: LocalizedStringResource = "Easy to guess. Add a word or two."

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 4) {
                ForEach(1...4, id: \.self) { bar in
                    Capsule()
                        .fill(bar <= max(score, 1) ? StrengthColor.of(score) : .faint.opacity(0.35))
                        .frame(height: 4)
                }
            }
            Text(plain: word)
                .font(.footnote)
                .foregroundStyle(.muted)
        }
        .accessibilityElement(children: .combine)
    }

    private var word: LocalizedStringResource {
        switch score {
        case ...2: advice
        case 3: "Good password"
        default: "Strong password"
        }
    }
}

/// The screen's main button. While its work goes on it shows that and takes
/// no taps.
struct BusyButton: View {
    let title: LocalizedStringResource
    let busy: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            ZStack {
                Text(plain: title)
                    .fontWeight(.semibold)
                    .opacity(busy ? 0 : 1)
                if busy {
                    ProgressView().tint(.accentInk)
                }
            }
            .foregroundStyle(.accentInk)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, minHeight: 50)
            .background(.accent1, in: .rect(cornerRadius: Metric.corner))
        }
        .buttonStyle(.plain)
        .disabled(busy)
    }
}

/// Another way to do what the main button does, under it.
struct SecondaryButton: View {
    let title: LocalizedStringResource
    let icon: String
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: icon).accessibilityHidden(true)
                Text(plain: title).fontWeight(.semibold)
            }
            .foregroundStyle(.accent1)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
            .frame(maxWidth: .infinity, minHeight: 50)
            .overlay { RoundedRectangle(cornerRadius: Metric.corner).strokeBorder(.accent1, lineWidth: 1) }
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

/// Why something works differently now, or what could be lost: no error, so
/// no colour of one.
struct Note: View {
    let text: LocalizedStringResource
    var warns = false

    var body: some View {
        Label {
            Text(plain: text).foregroundStyle(.fg)
        } icon: {
            Image(systemName: warns ? "exclamationmark.triangle" : "info.circle")
                .foregroundStyle(warns ? .warning : .accent1)
        }
        .font(.subheadline)
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.card, in: .rect(cornerRadius: Metric.corner))
        .accessibilityElement(children: .combine)
    }
}

/// A smaller action under a field or an empty list. All of it takes taps.
struct TextButton: View {
    let title: LocalizedStringResource
    var icon: String?
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                if let icon { Image(systemName: icon).accessibilityHidden(true) }
                Text(plain: title)
            }
            .foregroundStyle(.accent1)
            .frame(minHeight: Metric.touch)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
    }
}

/// What to do, in this order.
struct NumberedSteps: View {
    let steps: [LocalizedStringResource]

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            ForEach(steps.indices, id: \.self) { index in
                HStack(alignment: .firstTextBaseline, spacing: 12) {
                    Text(verbatim: "\(index + 1)")
                        .monospacedDigit()
                        .fontWeight(.semibold)
                        .foregroundStyle(.accent1)
                    Text(plain: steps[index]).foregroundStyle(.fg)
                }
                .accessibilityElement(children: .combine)
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(.card, in: .rect(cornerRadius: Metric.corner))
    }
}

/// Something to do about the vault, over the list.
struct OfferCard<Buttons: View>: View {
    let icon: String
    let title: LocalizedStringResource
    let text: LocalizedStringResource
    var problem: Problem?
    @ViewBuilder let buttons: Buttons
    @Environment(\.dynamicTypeSize) private var size

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline, spacing: 8) {
                // The largest text needs the room.
                if !size.isAccessibilitySize {
                    Image(systemName: icon).foregroundStyle(.accent1).accessibilityHidden(true)
                }
                Text(plain: title).foregroundStyle(.fg).accessibilityAddTraits(.isHeader)
            }
            .font(.headline)
            Text(plain: text)
                .font(.subheadline)
                .foregroundStyle(.muted)
            if let problem { ErrorText(problem: problem).padding(.top, 4) }
            // Under each other where they have no room side by side.
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 24) { buttons }
                VStack(alignment: .leading, spacing: 0) { buttons }
            }
        }
        .padding(.top, 6)
        .listRowBackground(Color.card)
    }
}

/// What went wrong, read out as it appears.
struct ErrorText: View {
    let problem: Problem

    var body: some View {
        Label {
            Text(plain: problem.message)
        } icon: {
            Image(systemName: "exclamationmark.circle.fill")
        }
        .font(.subheadline)
        .foregroundStyle(.critical)
        .onAppear { announce() }
        .onChange(of: problem) { announce() }
    }

    private func announce() {
        AccessibilityNotification.Announcement(String(localized: problem.message)).post()
    }
}
