import AVFoundation
import SwiftUI

/// The back camera, looking for a QR code. It keeps no picture.
final class CodeCamera: NSObject, AVCaptureMetadataOutputObjectsDelegate, @unchecked Sendable {
    enum Access {
        case ready, denied
        /// This iPhone has none, as the Simulator.
        case missing
    }

    let session = AVCaptureSession()
    private let queue = DispatchQueue(label: "dev.sshkeymanager.camera", qos: .userInitiated)
    private let found: @MainActor (String) -> Void

    /// `found` gets the text of each code, again and again while it is seen.
    init(found: @escaping @MainActor (String) -> Void) {
        self.found = found
    }

    /// Whether the app may use the camera; asks the user the first time.
    static func access() async -> Access {
        guard device != nil else { return .missing }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized: return .ready
        case .notDetermined: return await AVCaptureDevice.requestAccess(for: .video) ? .ready : .denied
        default: return .denied
        }
    }

    static var device: AVCaptureDevice? { AVCaptureDevice.default(for: .video) }

    // Starting and stopping block.
    func start() {
        queue.async { [self] in
            if session.inputs.isEmpty { setUp() }
            session.startRunning()
        }
    }

    func stop() {
        queue.async { [self] in session.stopRunning() }
    }

    private func setUp() {
        session.beginConfiguration()
        defer { session.commitConfiguration() }
        let output = AVCaptureMetadataOutput()
        guard let device = Self.device, let input = try? AVCaptureDeviceInput(device: device),
            session.canAddInput(input), session.canAddOutput(output)
        else { return }
        session.addInput(input)
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: queue)
        // Only once it is in the session does it offer any.
        output.metadataObjectTypes = output.availableMetadataObjectTypes.filter { $0 == .qr }
    }

    func metadataOutput(
        _: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from _: AVCaptureConnection
    ) {
        let codes = objects.compactMap { ($0 as? AVMetadataMachineReadableCodeObject)?.stringValue }
        guard let code = codes.first else { return }
        Task { @MainActor [found] in found(code) }
    }
}

/// What the camera sees, the right way up however the iPhone is held.
struct CameraPicture: UIViewRepresentable {
    let session: AVCaptureSession

    func makeUIView(context _: Context) -> Picture {
        let view = Picture()
        view.show(session)
        return view
    }

    func updateUIView(_: Picture, context _: Context) {}

    final class Picture: UIView {
        private var turning: AVCaptureDevice.RotationCoordinator?
        private var watching: NSKeyValueObservation?

        override static var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }

        fileprivate func show(_ session: AVCaptureSession) {
            guard let picture = layer as? AVCaptureVideoPreviewLayer else { return }
            picture.videoGravity = .resizeAspectFill
            picture.session = session
            guard let device = CodeCamera.device else { return }
            let turning = AVCaptureDevice.RotationCoordinator(device: device, previewLayer: picture)
            self.turning = turning
            watching = turning.observe(\.videoRotationAngleForHorizonLevelPreview, options: .initial) {
                [weak self] _, _ in
                // It changes on the main thread, with the screen.
                MainActor.assumeIsolated { self?.turn() }
            }
        }

        override func layoutSubviews() {
            super.layoutSubviews()
            // The session has a connection once the camera is set up.
            turn()
        }

        private func turn() {
            guard let turning, let connection = (layer as? AVCaptureVideoPreviewLayer)?.connection else { return }
            let angle = turning.videoRotationAngleForHorizonLevelPreview
            if connection.isVideoRotationAngleSupported(angle) { connection.videoRotationAngle = angle }
        }
    }
}
