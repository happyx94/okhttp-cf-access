plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.maven.publish) apply false
}

allprojects {
    group = "io.github.happyx94"
    version = providers.gradleProperty("VERSION_NAME").getOrElse("0.1.3-SNAPSHOT")
}
