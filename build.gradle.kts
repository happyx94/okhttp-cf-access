plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.maven.publish) apply false
    alias(libs.plugins.kotlinx.bcv)
}

// The core module's public API dump lives in core/api. `./gradlew apiCheck` (part of `check`) fails when it changes;
// run `./gradlew apiDump` and review the diff when you change the API on purpose. The validator doesn't see the
// android module (it uses AGP's built-in Kotlin), so check that one with javap before a release.
apiValidation {
    ignoredProjects += listOf("sample")
}

allprojects {
    group = "io.github.happyx94"
    version = providers.gradleProperty("VERSION_NAME").getOrElse("0.2.0-SNAPSHOT")
}
