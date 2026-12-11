plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.vegsh.vpn"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.vegsh.warp"
        minSdk = 24
        targetSdk = 34
        versionCode = 29
        versionName = "1.4.3"
        // 与原版 com.vegsh.vpn 共存：换 applicationId 即可，
        // namespace 保持 com.vegsh.vpn 不动，这样所有 Kotlin 源码的
        // package 声明与 R / Binding 引用都不用改。

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a")
        }
    }

    signingConfigs {
        create("release") {
            val ks = rootProject.file("vegsh-release.jks")
            if (ks.exists()) {
                storeFile = ks
                storePassword = "vegsh_release_store_2026"
                keyAlias = "vegsh"
                keyPassword = "vegsh_release_store_2026"
                // 三种方案全开：老 ROM 只认 v1，Android 7+ 认 v2，
                // Android 9+ 认 v3。之前只出了 v2，部分机型和
                // 覆盖升级场景会因缺少 v3 而失败。
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            val relSign = signingConfigs.findByName("release")
            if (relSign != null && rootProject.file("vegsh-release.jks").exists()) {
                signingConfig = relSign
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isDebuggable = true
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
        buildConfig = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.google.code.gson:gson:2.11.0")
    implementation("androidx.webkit:webkit:1.11.0")
}
