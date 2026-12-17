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
