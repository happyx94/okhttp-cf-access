import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinVersion

plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.maven.publish)
}

// Tests run against OkHttp 4.12 by default. CI also runs them with -PokhttpTestVersion=5.x to prove the
// library works unchanged on OkHttp 5 (the published POM still declares 4.12; Gradle resolves up to 5.x
// when the app uses 5.x).
val okhttpTestVersion = providers.gradleProperty("okhttpTestVersion").orNull

kotlin {
    explicitApi()
    jvmToolchain(17)
    // Consumers on Kotlin 2.0+ can read this library's metadata; don't force a newer kotlin-stdlib on them.
    coreLibrariesVersion = "2.1.21"
    compilerOptions {
        apiVersion.set(KotlinVersion.KOTLIN_2_1)
        languageVersion.set(KotlinVersion.KOTLIN_2_1)
        jvmTarget.set(JvmTarget.JVM_11)
        freeCompilerArgs.add("-Xjdk-release=11")
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

dependencies {
    api(libs.okhttp)
    // Only needed by apps that call HttpLoggingInterceptor.redactCfAccessHeaders(); not a runtime dependency.
    compileOnly(libs.okhttp.logging)

    testImplementation(libs.junit)
    if (okhttpTestVersion != null) {
        testImplementation("com.squareup.okhttp3:okhttp:$okhttpTestVersion")
        testImplementation("com.squareup.okhttp3:mockwebserver:$okhttpTestVersion")
        testImplementation("com.squareup.okhttp3:logging-interceptor:$okhttpTestVersion")
    } else {
        testImplementation(libs.okhttp.mockwebserver)
        testImplementation(libs.okhttp.logging)
    }
}

tasks.test {
    testLogging {
        events("passed", "skipped", "failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

mavenPublishing {
    publishToMavenCentral()
    if (providers.gradleProperty("signingInMemoryKey").isPresent) {
        signAllPublications()
    }
    coordinates("io.github.happyx94", "okhttp-cf-access-core", version.toString())
    pom {
        name.set("okhttp-cf-access-core")
        description.set("Cloudflare Access (Zero Trust) interceptors for OkHttp: service tokens, login detection, token store, redaction.")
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
