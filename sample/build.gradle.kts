plugins {
    alias(libs.plugins.kotlin.jvm)
    application
}

kotlin {
    jvmToolchain(17)
}

dependencies {
    implementation(project(":core"))
    implementation(libs.okhttp.logging)
}

application {
    mainClass.set("io.github.happyx94.cfaccess.sample.MainKt")
}

// src/test only holds README snippets that must compile; there are no tests to run.
tasks.withType<Test>().configureEach {
    failOnNoDiscoveredTests.set(false)
}
