import java.io.ByteArrayOutputStream
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.Base64
import javax.inject.Inject
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

/** The Cargo workspace: the repository's root, two folders up. */
val cargoWorkspace: Directory = rootProject.layout.projectDirectory.dir("../..")

/** Android ABIs the Rust library is built for (see gradle.properties). */
val rustAbis: List<String> =
    providers.gradleProperty("rustAbis").get().split(',').map(String::trim).filter(String::isNotEmpty)

val minSdkVersion = 29

/**
 * The app's version: the workspace's (`[workspace.package]` in Cargo.toml),
 * which the release script bumps, so the app and its core always agree.
 */
val appVersion: String =
    providers.fileContents(cargoWorkspace.file("Cargo.toml")).asText.get().let { toml ->
        Regex("""(?m)^\[workspace\.package]\nversion = "(\d+\.\d+\.\d+)"""").find(toml)?.groupValues?.get(1)
            ?: error("no version in [workspace.package] of Cargo.toml")
    }

/** Grows with every release: 0.11.0 is 11000, 1.2.3 is 1002003. */
val appVersionCode: Int =
    appVersion.split('.').map(String::toInt).let { (major, minor, patch) ->
        major * 1_000_000 + minor * 1_000 + patch
    }

/**
 * The release key, when the environment has it (see "Release signing" below):
 * the keystore's password, the key's alias, and the key's password if it has
 * one of its own. Null otherwise: release builds are unsigned, as before.
 */
data class ReleaseKey(val storePassword: String, val alias: String, val keyPassword: String)

val releaseKey: ReleaseKey? = run {
    fun env(name: String) = providers.environmentVariable(name).orNull?.takeIf(String::isNotEmpty)
    val keystore = env("ANDROID_KEYSTORE_BASE64")
    val storePassword = env("ANDROID_KEYSTORE_PASSWORD")
    val alias = env("ANDROID_KEY_ALIAS")
    when {
        keystore == null && storePassword == null && alias == null -> null
        keystore == null || storePassword == null || alias == null ->
            error("release signing needs ANDROID_KEYSTORE_BASE64, ANDROID_KEYSTORE_PASSWORD and ANDROID_KEY_ALIAS together")
        else -> ReleaseKey(storePassword, alias, env("ANDROID_KEY_PASSWORD") ?: storePassword)
    }
}

/** Where the release keystore is while a release build is packaged, and only then. */
val releaseKeystore: Provider<RegularFile> = layout.buildDirectory.file("release-key/release.p12")

android {
    namespace = "dev.sshkeymanager.android"
    // Android 17's second minor release, which Compose's libraries need.
    compileSdk {
        version = release(37) { minorApiLevel = 2 }
    }
    // The NDK cargo-ndk links the Rust library with.
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "dev.sshkeymanager.android"
        minSdk = minSdkVersion
        targetSdk = 37
        versionCode = appVersionCode
        versionName = appVersion
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // Only the ABIs the Rust library exists for, so JNA's other native
        // parts stay out of the APK.
        ndk { abiFilters += rustAbis }
    }

    signingConfigs {
        if (releaseKey != null) {
            create("release") {
                storeFile = releaseKeystore.get().asFile
                storeType = "PKCS12"
                storePassword = releaseKey.storePassword
                keyAlias = releaseKey.alias
                keyPassword = releaseKey.keyPassword
                // Android 10 and newer read v2 and v3; v1 (JAR signing) is
                // for Android 6 and older, and v4 for streaming installs.
                enableV1Signing = false
                enableV2Signing = true
                enableV3Signing = true
                enableV4Signing = false
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
    }

    androidResources {
        // The languages in Android's per-app language settings, from the
        // `values-*` folders (res/resources.properties names the default).
        generateLocaleConfig = true
    }

    lint {
        warningsAsErrors = true
        abortOnError = true
        // These compare with the newest releases online, so the result would
        // change from one day to the next; versions are bumped on purpose.
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
        // It can't read the ABI list from gradle.properties, which has x86_64.
        disable += "ChromeOsAbiSupport"
    }
}

kotlin {
    compilerOptions {
        jvmTarget = JvmTarget.JVM_17
    }
}

dependencies {
    implementation(platform(libs.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.androidx.autofill)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.compose.material3)
    implementation(libs.compose.material.icons.core)
    implementation(libs.compose.ui)
    implementation(libs.compose.ui.tooling.preview)
    // Termux's terminal emulator and view, vendored (termux/README.md).
    implementation(project(":termux"))
    implementation(libs.jna) {
        artifact { type = "aar" }
    }
    implementation(libs.zxing.core)
    debugImplementation(libs.compose.ui.tooling)
    debugImplementation(libs.compose.ui.test.manifest)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)

    androidTestImplementation(platform(libs.compose.bom))
    androidTestImplementation(libs.androidx.test.junit)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.uiautomator)
    androidTestImplementation(libs.compose.ui.test.junit4)
}

// --- Release signing -----------------------------------------------------------
//
// A release build is signed only when the environment has the release key:
// ANDROID_KEYSTORE_BASE64 (the PKCS12 keystore, base64), ANDROID_KEYSTORE_PASSWORD
// and ANDROID_KEY_ALIAS, and ANDROID_KEY_PASSWORD for a key with a password of its
// own. That is for installing a release build of your own over the published app,
// which Android allows only with the same key. The release workflow doesn't sign
// here: it signs the unsigned APK in a job that never builds
// (.github/scripts/android_release.sh), so code that runs while building (Gradle
// plugins, Cargo build scripts) never shares a machine with the key.
//
// The keystore is written into the build folder, readable by its owner only, just
// before the APK is packaged, and deleted right after, whether packaging worked
// or not. The passwords are configuration, which Gradle keeps encrypted in its
// configuration cache (.gradle/configuration-cache).

/** Writes the release keystore from ANDROID_KEYSTORE_BASE64, or deletes it. */
abstract class ReleaseKeystore : DefaultTask() {
    @get:Internal abstract val keystore: RegularFileProperty
    @get:Internal abstract val write: Property<Boolean>

    @TaskAction
    fun run() {
        val file = keystore.get().asFile.toPath()
        Files.deleteIfExists(file)
        if (!write.get()) return
        // Read here, not as an input: Gradle keeps inputs on disk.
        val encoded = System.getenv("ANDROID_KEYSTORE_BASE64") ?: error("ANDROID_KEYSTORE_BASE64 isn't set")
        val bytes = Base64.getMimeDecoder().decode(encoded)
        Files.createDirectories(file.parent)
        try {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))
        } catch (_: UnsupportedOperationException) {
            Files.createFile(file) // Windows: the build folder's own permissions.
        }
        Files.write(file, bytes)
    }
}

if (releaseKey != null) {
    val writeReleaseKeystore =
        tasks.register<ReleaseKeystore>("writeReleaseKeystore") {
            description = "Writes the release keystore from the environment, for signing."
            keystore = releaseKeystore
            write = true
        }
    val deleteReleaseKeystore =
        tasks.register<ReleaseKeystore>("deleteReleaseKeystore") {
            description = "Deletes the release keystore writeReleaseKeystore wrote."
            keystore = releaseKeystore
            write = false
        }
    // The tasks that read the keystore. A finalizer runs once, after all of
    // them that run. By name, so that no other task is created to tell.
    tasks.named { it in setOf("validateSigningRelease", "packageRelease", "signReleaseBundle") }.configureEach {
        dependsOn(writeReleaseKeystore)
        finalizedBy(deleteReleaseKeystore)
    }
}

// --- The other apps the autofill tests fill into ------------------------------
//
// `:otherapp` is installed on the device before the tests (the one
// ANDROID_SERIAL names, as for the tests themselves) and removed after them.
// Its fake browser has Cromite's package name: it never replaces a real
// Cromite (`adb install -r` over an app signed by another key fails, and the
// run goes on without it; its test is skipped), and only a fake this build
// installed is removed.

/** Installs or removes `:otherapp`'s fake browser, see above. */
abstract class FakeBrowser : DefaultTask() {
    @get:Inject abstract val exec: ExecOperations

    @get:Internal abstract val adb: RegularFileProperty
    @get:Internal abstract val apk: RegularFileProperty

    /** Written when this build installed the fake, so that only then it is removed. */
    @get:Internal abstract val installed: RegularFileProperty

    @get:Input abstract val install: Property<Boolean>

    @TaskAction
    fun run() {
        val adb = adb.get().asFile.path
        val installed = installed.get().asFile
        if (install.get()) {
            val output = ByteArrayOutputStream()
            val result =
                exec.exec {
                    commandLine(adb, "install", "-r", "-t", apk.get().asFile.path)
                    standardOutput = output
                    errorOutput = output
                    isIgnoreExitValue = true
                }
            if (result.exitValue == 0) {
                installed.parentFile.mkdirs()
                installed.writeText(FAKE_PACKAGE)
            } else {
                logger.lifecycle("$FAKE_PACKAGE not installed (a real Cromite, or no single device): its autofill test is skipped.")
            }
        } else if (installed.exists()) {
            exec.exec {
                commandLine(adb, "uninstall", FAKE_PACKAGE)
                isIgnoreExitValue = true
            }
            installed.delete()
        }
    }

    companion object {
        const val FAKE_PACKAGE = "org.cromite.cromite"
    }
}

val fakeBrowserApk: RegularFile =
    rootProject.layout.projectDirectory.file("otherapp/build/outputs/apk/fakebrowser/debug/otherapp-fakebrowser-debug.apk")
val fakeBrowserInstalled: Provider<RegularFile> = layout.buildDirectory.file("otherapp/fake-browser-installed")

val installFakeBrowser =
    tasks.register<FakeBrowser>("installFakeBrowser") {
        description = "Installs :otherapp's fake browser for the autofill tests, never over a real Cromite."
        dependsOn(":otherapp:assembleFakebrowserDebug")
        adb = androidComponents.sdkComponents.adb
        apk = fakeBrowserApk
        installed = fakeBrowserInstalled
        install = true
    }
val uninstallFakeBrowser =
    tasks.register<FakeBrowser>("uninstallFakeBrowser") {
        description = "Removes the fake browser installFakeBrowser installed."
        adb = androidComponents.sdkComponents.adb
        apk = fakeBrowserApk
        installed = fakeBrowserInstalled
        install = false
    }

tasks.matching { it.name == "connectedDebugAndroidTest" }.configureEach {
    dependsOn(":otherapp:installPlainDebug", installFakeBrowser)
    finalizedBy(uninstallFakeBrowser, ":otherapp:uninstallPlainDebug")
}

// --- The Rust core -----------------------------------------------------------
//
// `crates/sshkm-mobile` is built for each ABI with cargo-ndk, and UniFFI's
// generator writes the Kotlin bindings from the built library. Both are
// generated sources of each variant: debug builds Cargo's dev profile, release
// its release profile.

/** Cargo from `-Pcargo`, `$CARGO`, rustup's usual place, or the PATH. */
fun cargoExecutable(): String =
    providers.gradleProperty("cargo").orNull
        ?: providers.environmentVariable("CARGO").orNull
        ?: File(System.getProperty("user.home"), ".cargo/bin/cargo").takeIf(File::canExecute)?.path
        ?: "cargo"

/** What the Rust library is built from, so Gradle knows when to build it again. */
fun rustSources(task: Task): ConfigurableFileCollection =
    task.project.files(
        cargoWorkspace.dir("crates/sshkm-core"),
        cargoWorkspace.dir("crates/sshkm-mobile"),
        cargoWorkspace.dir("crates/sshkm-ssh"),
        cargoWorkspace.file("Cargo.toml"),
        cargoWorkspace.file("Cargo.lock"),
        cargoWorkspace.file("rust-toolchain.toml"),
    )

abstract class CargoNdkBuild : DefaultTask() {
    @get:Inject abstract val exec: ExecOperations

    @get:InputFiles
    @get:PathSensitive(PathSensitivity.RELATIVE)
    abstract val sources: ConfigurableFileCollection

    @get:Input abstract val cargo: Property<String>
    @get:Input abstract val abis: ListProperty<String>
    @get:Input abstract val platform: Property<Int>
    @get:Input abstract val release: Property<Boolean>

    /** Cargo features of `sshkm-mobile`: `test-vault`, `test-hosts` and `test-server` in debug builds only. */
    @get:Input abstract val features: ListProperty<String>

    @get:Internal abstract val workspace: DirectoryProperty
    @get:Internal abstract val ndk: DirectoryProperty

    /** `<abi>/libsshkm_mobile.so`, as `jniLibs` expects. */
    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @TaskAction
    fun build() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        exec.exec {
            workingDir = workspace.get().asFile
            environment("ANDROID_NDK_HOME", ndk.get().asFile.path)
            // Backtraces keep file and line; the rest of the debug info would
            // make the library some 200 MB before it is stripped.
            environment("CARGO_PROFILE_DEV_DEBUG", "line-tables-only")
            // The release profile strips symbols, and with them the metadata
            // UniFFI writes the bindings from; strip only the debug info here.
            // Packaging strips the library again.
            environment("CARGO_PROFILE_RELEASE_STRIP", "debuginfo")
            // The release profile aborts on a panic, which would kill the app
            // from inside a call; unwinding lets UniFFI turn it into an
            // InternalException the app can show.
            environment("CARGO_PROFILE_RELEASE_PANIC", "unwind")
            val args = mutableListOf(cargo.get(), "ndk")
            abis.get().forEach { args += listOf("-t", it) }
            args += listOf("-P", platform.get().toString(), "-o", out.path, "build", "-p", "sshkm-mobile", "--locked")
            if (release.get()) args += "--release"
            if (features.get().isNotEmpty()) args += listOf("--features", features.get().joinToString(","))
            commandLine(args)
        }
    }
}

abstract class UniffiBindings : DefaultTask() {
    @get:Inject abstract val exec: ExecOperations

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val library: RegularFileProperty

    @get:InputFile
    @get:PathSensitive(PathSensitivity.NONE)
    abstract val config: RegularFileProperty

    @get:Input abstract val cargo: Property<String>
    @get:Internal abstract val workspace: DirectoryProperty

    @get:OutputDirectory abstract val outputDir: DirectoryProperty

    @TaskAction
    fun generate() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        exec.exec {
            workingDir = workspace.get().asFile
            commandLine(
                cargo.get(), "run", "--locked", "-q", "-p", "sshkm-mobile", "--features", "bindgen",
                "--bin", "uniffi-bindgen", "--",
                "generate", "--library", library.get().asFile.path,
                "--language", "kotlin", "--no-format", "--out-dir", out.path,
            )
        }
    }
}

androidComponents {
    onVariants { variant ->
        val name = variant.name.replaceFirstChar(Char::uppercase)
        val rust = tasks.register<CargoNdkBuild>("cargoBuild$name") {
            group = "rust"
            description = "Builds the Rust core for ${variant.name} with cargo-ndk."
            sources.from(rustSources(this))
            cargo = cargoExecutable()
            abis = rustAbis
            platform = minSdkVersion
            release = variant.buildType == "release"
            // The made-up vault and hosts debug builds can take until pairing
            // exists, and the SSH server their tests connect to; a release
            // library has none of them nor their bindings.
            features = if (variant.buildType == "release") emptyList() else listOf("test-vault", "test-hosts", "test-server")
            workspace = cargoWorkspace
            ndk = androidComponents.sdkComponents.ndkDirectory
            outputDir = layout.buildDirectory.dir("rust/${variant.name}/jniLibs")
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(rust, CargoNdkBuild::outputDir)

        val bindings = tasks.register<UniffiBindings>("uniffiBindings$name") {
            group = "rust"
            description = "Writes the Kotlin bindings of the Rust core for ${variant.name}."
            library = rust.flatMap { it.outputDir.file("${rustAbis.first()}/libsshkm_mobile.so") }
            config = cargoWorkspace.file("crates/sshkm-mobile/uniffi.toml")
            cargo = cargoExecutable()
            workspace = cargoWorkspace
            outputDir = layout.buildDirectory.dir("rust/${variant.name}/kotlin")
        }
        variant.sources.kotlin?.addGeneratedSourceDirectory(bindings, UniffiBindings::outputDir)
    }
}
