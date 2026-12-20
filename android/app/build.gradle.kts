plugins { id("com.android.application"); id("org.jetbrains.kotlin.android") }
android {
    namespace = "org.yrl.android"
    compileSdk = 35
    buildToolsVersion = "35.0.0"
    defaultConfig {
        applicationId = "org.yrl.android"
        minSdk = 27
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0-dev"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
    }
    buildTypes { getByName("release") { isMinifyEnabled = false } }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
    packaging { jniLibs.excludes += listOf("**/libtermux.so") }
}
dependencies {
    implementation("com.termux.termux-app:terminal-emulator:0.118.0")
    implementation("com.termux.termux-app:terminal-view:0.118.0")
}
