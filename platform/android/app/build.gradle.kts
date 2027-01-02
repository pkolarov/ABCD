import javax.inject.Inject
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

// The NDK that builds libdds_android.so and strips it while packaging.
val ndkRelease = "28.2.13676358"

// The release version, as dds and dds-node report it. The one in Cargo.toml stays 0.1.0.
val release = rootProject.file("../../VERSION").readText().trim()

// Android, app stores and device management take a build as an update only when
// this number is higher: 1.9.0 is 10900.
val releaseCode = Regex("""(\d+)\.(\d{1,2})\.(\d{1,2})([-+].*)?""").matchEntire(release)?.destructured
    ?.let { (major, minor, patch) -> major.toInt() * 10_000 + minor.toInt() * 100 + patch.toInt() }
    ?: error("VERSION is not major.minor.patch: $release")

// -Pdds.skipNative=true builds the app without the Rust library. The app then
// starts, but says that the DDS library is not part of the build.
val skipNative = providers.gradleProperty("dds.skipNative").map { it != "false" }.orElse(false)

android {
    namespace = "com.dds.android"
    compileSdk = 37
    ndkVersion = ndkRelease

    defaultConfig {
        applicationId = "com.dds.android"
        minSdk = 26
        targetSdk = 36
        versionCode = releaseCode
        versionName = release
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk { abiFilters += "arm64-v8a" }
    }

    buildTypes {
        release {
            // Not minified: the classes in the release APK are the ones in the source.
            isMinifyEnabled = false
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        resources.excludes += "/META-INF/{AL2.0,LGPL2.1}"
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    lint {
        abortOnError = true
        // Newer versions of libraries are not a fault of this code.
        disable += listOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion")
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2026.09.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.1")
    // The parent of the app's theme (res/values/styles.xml): the version that
    // androidx.biometric brings anyway.
    implementation("androidx.appcompat:appcompat:1.2.0")
    implementation("androidx.core:core-ktx:1.20.0")
    implementation("androidx.fragment:fragment-ktx:1.9.2")
    implementation("androidx.biometric:biometric:1.4.0")
    implementation("androidx.work:work-runtime-ktx:2.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")
    // CTAP2 to a security key. The USB HID and NFC connections are our own.
    implementation("com.yubico.yubikit:core:3.4.0")
    implementation("com.yubico.yubikit:fido:3.4.0")

    testImplementation("junit:junit:4.13.2")

    androidTestImplementation(composeBom)
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test.uiautomator:uiautomator:2.4.1")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}

// libdds_android.so, built from ../rust with cargo-ndk into a jniLibs folder
// under app/build. Cargo decides what is out of date.
abstract class CargoNdkTask @Inject constructor(private val execOps: ExecOperations) : DefaultTask() {
    @get:OutputDirectory
    abstract val outputDir: DirectoryProperty

    @get:Internal
    abstract val repoDir: DirectoryProperty

    @get:Internal
    abstract val ndkDir: DirectoryProperty

    @get:Input
    abstract val skip: Property<Boolean>

    @TaskAction
    fun build() {
        val out = outputDir.get().asFile
        out.deleteRecursively()
        out.mkdirs()
        if (skip.get()) {
            logger.lifecycle("dds.skipNative is set: the APK has no libdds_android.so.")
            return
        }
        val cargoBin = System.getProperty("user.home") + "/.cargo/bin"
        val cargo = System.getenv("CARGO") ?: "$cargoBin/cargo"
        execOps.exec {
            workingDir = repoDir.get().asFile
            environment("ANDROID_NDK_HOME", ndkDir.get().asFile.absolutePath)
            environment("PATH", cargoBin + File.pathSeparator + System.getenv("PATH"))
            commandLine(
                cargo, "ndk", "-t", "arm64-v8a", "-P", "26", "-o", out.absolutePath,
                "build", "--release", "-p", "dds-android",
            )
        }
        // cargo-ndk also copies the libraries that some dependencies build of
        // themselves. Nothing loads those: only ours goes into the APK.
        out.walk().filter { it.isFile && it.name != "libdds_android.so" }.toList().forEach { it.delete() }
    }
}

androidComponents {
    val sdkDir = sdkComponents.sdkDirectory
    onVariants { variant ->
        val name = variant.name.replaceFirstChar { it.uppercase() }
        val cargo = tasks.register<CargoNdkTask>("cargoNdk$name") {
            group = "build"
            description = "Builds libdds_android.so for the $name APK."
            repoDir.set(rootProject.layout.projectDirectory.dir("../.."))
            ndkDir.set(sdkDir.map { it.dir("ndk/$ndkRelease") })
            skip.set(skipNative)
            outputs.upToDateWhen { false }
        }
        variant.sources.jniLibs?.addGeneratedSourceDirectory(cargo, CargoNdkTask::outputDir)
    }
}
