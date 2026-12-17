plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.maven.publish)
}

android {
    namespace = "io.github.happyx94.cfaccess.android"
    compileSdk = 36

    defaultConfig {
        minSdk = 21
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    lint {
        abortOnError = true
        warningsAsErrors = false
    }
}

kotlin {
    explicitApi()
    coreLibrariesVersion = "2.1.21"
    compilerOptions {
        apiVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_1)
        languageVersion.set(org.jetbrains.kotlin.gradle.dsl.KotlinVersion.KOTLIN_2_1)
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
    }
}

dependencies {
    api(project(":core"))
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) {
        signAllPublications()
    }
    coordinates("io.github.happyx94", "okhttp-cf-access-android", version.toString())
    pom {
        name.set("okhttp-cf-access-android")
        description.set("Android WebView login helper for okhttp-cf-access (Cloudflare Access / Zero Trust).")
        url.set("https://github.com/happyx94/okhttp-cf-access")
        inceptionYear.set("2026")
        licenses {
            license {
                name.set("The Apache Software License, Version 2.0")
                url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                distribution.set("repo")
            }
        }
        developers {
            developer {
                id.set("happyx94")
                name.set("Lu Labs (happyx94)")
                url.set("https://github.com/happyx94")
            }
        }
        organization {
            name.set("Lu Labs")
            url.set("https://github.com/happyx94")
        }
        scm {
            url.set("https://github.com/happyx94/okhttp-cf-access")
            connection.set("scm:git:git://github.com/happyx94/okhttp-cf-access.git")
            developerConnection.set("scm:git:ssh://git@github.com/happyx94/okhttp-cf-access.git")
        }
        issueManagement {
            system.set("GitHub")
            url.set("https://github.com/happyx94/okhttp-cf-access/issues")
        }
    }
}

// src/test only holds README snippets that must compile; there are no tests to run.
tasks.withType<Test>().configureEach {
    failOnNoDiscoveredTests.set(false)
}
