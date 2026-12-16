plugins {
    java
    application
    id("com.gradleup.shadow") version "8.3.5"
    id("org.graalvm.buildtools.native") version "0.10.4"
}
group = "com.tarpit"
version = "3.0.0"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(25))
    }
}

repositories {
    mavenCentral()
}

val vertxVersion = "4.5.11"
val slf4jVersion = "2.0.16"

dependencies {
    implementation("io.vertx:vertx-web:$vertxVersion")
    implementation("org.slf4j:slf4j-simple:$slf4jVersion")
}

application {
    mainClass.set("io.honeypot.Main")
}

tasks.shadowJar {
    archiveBaseName.set("llm-markov-tarpit")
    archiveClassifier.set("all")
    mergeServiceFiles()
    exclude(
        "META-INF/*.SF",
        "META-INF/*.DSA",
        "META-INF/*.RSA",
        "META-INF/versions/*/module-info.class",
        "module-info.class"
    )
}

tasks.build {
    dependsOn(tasks.shadowJar)
}
graalvmNative {
    binaries {
        named("main") {
            imageName.set("llm-markov-tarpit")
            mainClass.set("io.honeypot.Main")
            buildArgs.addAll(
                "--no-fallback",
                "-O2",
                "-march=compatibility"
            )
        }
    }
}
