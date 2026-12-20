// Gradle init script for tools/checks/checks/07-gradle-verification.sh. It is not part of the
// app build: the check passes it with --init-script.
//
// Gradle verifies a jar or aar only when the file itself is requested. Resolving the
// dependency graph (what :app:osvLockfile does) checks the .pom/.module files but never the
// jars, so this task asks for the files of the release runtime classpath.
gradle.projectsEvaluated {
    rootProject.allprojects.find { it.path == ":app" }?.let { app ->
        app.tasks.register("resolveReleaseArtifactsForChecks") {
            val runtime = app.configurations.named("enterpriseReleaseRuntimeClasspath")
            doLast {
                val files = runtime.get().incoming.artifactView {
                    lenient(false)
                    // Raw published files: no Android transforms, so nothing is built.
                    attributes {
                        attribute(org.gradle.api.attributes.Attribute.of("artifactType", String::class.java), "aar")
                    }
                }.files.files + runtime.get().incoming.artifactView {
                    lenient(false)
                    attributes {
                        attribute(org.gradle.api.attributes.Attribute.of("artifactType", String::class.java), "jar")
                    }
                }.files.files
                println("resolveReleaseArtifactsForChecks: ${files.size} files")
            }
        }
    }
}
