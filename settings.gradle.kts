rootProject.name = "CloudstreamMovieBox"

// Repositories live in the root build only; a copied module must not
// silently resolve dependencies from somewhere else.
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        maven {
            url = uri("https://jitpack.io")
            // JitPack only for NiceHttp; nothing else may resolve there.
            content {
                includeModule("com.github.Blatzar", "NiceHttp")
            }
        }
    }
}

// Explicit module list: a stray folder with a build.gradle.kts must not
// silently become a published plugin.
include("MovieBox", "MovieBoxHD")
