rootProject.name = "CloudstreamMovieBox"

// Explicit module list: a stray folder with a build.gradle.kts must not
// silently become a published plugin.
include("MovieBox", "MovieBoxHD")
