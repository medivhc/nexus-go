plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.nexusgo.android"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.nexusgo.android"
        minSdk = 21 // gomobile bind default (route A, no -androidapi)
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        viewBinding = true
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.activity:activity-ktx:1.9.0")
    // R143: 15-minute keep-alive patrol.
    implementation("androidx.work:work-runtime-ktx:2.9.0")
    // R79: QR join-code scan (ZXing core is a transitive dep).
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")

    // The Go core, bound by android/bind.sh (not committed).
    implementation(files("libs/nexusgo.aar"))
}
