// Termux's terminal emulator and terminal view (Apache License 2.0), vendored
// from termux-app at a pinned commit: see README.md here for which one, why,
// and what this copy changes.
plugins {
    alias(libs.plugins.android.library)
}

android {
    // The view's resources are `com.termux.view.R`, as upstream.
    namespace = "com.termux.view"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        minSdk = 29
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        // Termux's own tests call android.util.Base64 and the like as they do upstream.
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation(libs.androidx.annotation)
    testImplementation(libs.junit)
}
