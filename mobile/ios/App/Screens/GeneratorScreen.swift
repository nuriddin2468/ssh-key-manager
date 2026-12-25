import SwiftUI

/// The password generator: on its own, to copy a password, or over a form
/// that takes it.
struct GeneratorScreen: View {
    private let notices: Notices?
    private let use: ((String) -> Void)?
    @State private var model = GeneratorModel()

    init(notices: Notices) {
        self.notices = notices
        use = nil
    }

    init(use: @escaping (String) -> Void) {
        notices = nil
        self.use = use
    }

    var body: some View {
        List {
            Section {
                password
                Button("Generate another", systemImage: "arrow.clockwise") { model.generate() }
                    .listRowBackground(Color.card)
            }
            Section { options }
        }
        .listSectionSpacing(20)
        .scrollContentBackground(.hidden)
        .background(.canvas)
        .navigationTitle("Password generator")
        .navigationBarTitleDisplayMode(.inline)
        .safeAreaInset(edge: .bottom) {
            if let use, let password = model.password {
                BusyButton(title: "Use this password", busy: false) { use(password) }
                    .frame(maxWidth: Metric.content)
                    .padding(.horizontal, 20)
                    .padding(.vertical, 12)
                    .frame(maxWidth: .infinity)
                    .background(.canvas)
            }
        }
    }

    @ViewBuilder private var password: some View {
        if let password = model.password {
            FieldRow(label: "Generated password") {
                VStack(alignment: .leading, spacing: 10) {
                    SecretText(text: password)
                    StrengthMeter(score: model.score, advice: "Easy to guess. Make it longer.")
                }
            } buttons: {
                if let notices {
                    IconButton(label: Text("Copy \(String(localized: "Generated password"))"), icon: "square.on.square") {
                        Clipboard.copy(password, secret: true)
                        notices.show(.copiedSecret("Generated password"))
                    }
                }
            }
        } else if let problem = model.problem {
            ErrorText(problem: problem).listRowBackground(Color.card)
        }
    }

    @ViewBuilder private var options: some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text("Length")
                Spacer()
                Text(verbatim: "\(model.options.length)").monospacedDigit()
            }
            .foregroundStyle(.fg)
            // Without a step of its own, or iOS draws a dot for each.
            Slider(value: length, in: Double(GeneratorModel.lengths.lowerBound)...Double(GeneratorModel.lengths.upperBound))
        }
        // One element for VoiceOver, with a length to step by one: the slider
        // alone says a part of 1, and takes no other steps.
        .accessibilityElement()
        .accessibilityLabel("Length")
        .accessibilityValue(Text(verbatim: "\(model.options.length)"))
        .accessibilityAdjustableAction { direction in
            switch direction {
            case .increment: length.wrappedValue += 1
            case .decrement: length.wrappedValue -= 1
            @unknown default: break
            }
        }
        .listRowBackground(Color.card)
        Group {
            Toggle("Lowercase letters", isOn: $model.options.lowercase)
            Toggle("Capital letters", isOn: $model.options.uppercase)
            Toggle("Digits", isOn: $model.options.digits)
            Toggle("Symbols", isOn: $model.options.symbols)
            Toggle("Leave out look-alikes (I l 1 O 0 o)", isOn: $model.options.avoidAmbiguous)
        }
        .foregroundStyle(.fg)
        .listRowBackground(Color.card)
    }

    private var length: Binding<Double> {
        Binding {
            Double(model.options.length)
        } set: { length in
            let range = GeneratorModel.lengths
            let length = UInt16(min(max(Int(length.rounded()), range.lowerBound), range.upperBound))
            if length != model.options.length { model.options.length = length }
        }
    }
}
