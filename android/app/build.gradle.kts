plugins {
    id("com.android.application") version "8.7.3"
    id("org.jetbrains.kotlin.android") version "2.0.21"
}
android {
    namespace = "xyz.jnsystems.commander"
    compileSdk = 35
    defaultConfig {
        applicationId = "xyz.jnsystems.commander"
        minSdk = 26
        targetSdk = 35
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        versionCode = 4
        versionName = "0.3.1"
        manifestPlaceholders["appLabel"] = "Connection Commander"
    }
    buildTypes {
        create("pilot") {
            initWith(getByName("debug"))
            applicationIdSuffix = ".pilot"
            versionNameSuffix = "-pilot"
            manifestPlaceholders["appLabel"] = "Connection Commander Pilot"
            matchingFallbacks += listOf("debug")
        }
    }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
    kotlinOptions { jvmTarget = "17" }
}

dependencies {
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
}
