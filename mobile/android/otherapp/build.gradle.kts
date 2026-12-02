// Another app, for the autofill tests of :app to fill into: a sign-in
// screen, installed on its own, as a real app is (not the test APK, which
// Android shows to the app under test whatever it declares). Two of it:
// `plain`, an app like any other, and `fakebrowser`, with the package name
// of a browser on the core's allowlist and the debug key's certificate,
// which autofill must refuse. Java and the framework only. Never published.
plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "dev.sshkeymanager.otherapp"
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }

    defaultConfig {
        minSdk = 29
        targetSdk = 37
        versionCode = 1
        versionName = "1"
    }

    flavorDimensions += "identity"
    productFlavors {
        create("plain") {
            dimension = "identity"
            applicationId = "dev.sshkeymanager.otherapp"
        }
        create("fakebrowser") {
            dimension = "identity"
            // Cromite's package name (on the allowlist), not its certificate.
            applicationId = "org.cromite.cromite"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        abortOnError = true
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
    }
}
