plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
// AGP generates one instrumentation declaration. Select a runner per test APK
// so the two Android tests do not overwrite each other in the merged manifest.
val yrlTestMode = providers.gradleProperty("yrlTestMode").orElse("capabilities").get()
val yrlTestRunner = when (yrlTestMode) {
    "capabilities" -> "org.yrl.android.CapabilitiesInstrumentation"
    "lab" -> "org.yrl.android.LabInstrumentation"
    else -> throw GradleException("yrlTestMode must be capabilities or lab")
}
val yrlIsolatedApp = providers.gradleProperty("yrlIsolatedApp").orElse("false").get().toBooleanStrict()
val yrlAppId = "org.yrl.android"
val yrlTestTarget = if (yrlIsolatedApp) "$yrlAppId.bsilab" else yrlAppId

android {
    namespace = "org.yrl.android"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    defaultConfig {
        applicationId = yrlAppId
        testInstrumentationRunner = yrlTestRunner
        testApplicationId = if (yrlTestMode == "lab") "$yrlTestTarget.testlab" else "$yrlTestTarget.test"
        minSdk = 27
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0-dev"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }
    buildTypes {
        getByName("debug") {
            if (yrlIsolatedApp) applicationIdSuffix = ".bsilab"
        }
        getByName("release") { isMinifyEnabled = false }
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    packaging { jniLibs.excludes += listOf("**/libtermux.so") }
}
dependencies {
    implementation("com.termux.termux-app:terminal-emulator:0.118.0")
    implementation("com.termux.termux-app:terminal-view:0.118.0")
}
