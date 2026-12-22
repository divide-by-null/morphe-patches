plugins {
    kotlin("jvm")
}

dependencies {
    implementation(project(":patches"))
    implementation("io.github.morpheapp:morphe-patcher:2.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
}

tasks.register<JavaExec>("runPatcher") {
    workingDir = rootProject.projectDir
    val apk = providers.gradleProperty("apk").get()
    val out = providers.gradleProperty("out").getOrElse("patched.apk")
    val mpp = providers.gradleProperty("mpp").getOrElse("patches/build/libs/patches-1.0.11.mpp")
    mainClass.set("util.DriverKt")
    classpath = sourceSets["main"].runtimeClasspath + files(project(":patches").tasks.named<Jar>("jar").flatMap { it.archiveFile })
    args(apk, out, mpp)
}