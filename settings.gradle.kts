pluginManagement {
    repositories {
        // 修复：官方源优先。原实现把阿里云镜像排在前面，而镜像常有
        // ①插件版本缺失（如 KSP 2.1.0-1.0.29 在 Google Maven 里不存在）
        // ②间歇 502，导致 CI（海外 runner）上插件解析直接失败。
        // 国内镜像下沉为加速回退（命中缓存时仍生效）。
        google()
        mavenCentral()
        gradlePluginPortal()
        maven {
            setUrl("https://maven.aliyun.com/repository/public")
        }
        maven {
            setUrl("https://maven.aliyun.com/repository/google")
        }
        maven {
            setUrl("https://maven.aliyun.com/repository/jcenter")
        }
        maven {
            setUrl("https://maven.aliyun.com/nexus/content/repositories/releases")
        }
        maven {
            setUrl("https://jitpack.io")
        }
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        // 同上：官方源优先，国内镜像回退
        google()
        mavenCentral()
        maven { url = uri("https://jitpack.io") }
        maven {
            setUrl("https://maven.aliyun.com/repository/public")
        }
        maven {
            setUrl("https://maven.aliyun.com/repository/google")
        }
        maven {
            setUrl("https://maven.aliyun.com/repository/jcenter")
        }
        maven {
            setUrl("https://maven.aliyun.com/nexus/content/repositories/releases")
        }
    }
}

rootProject.name = "WebReverseMCP"

include(":app")

// core
include(":core:core-common")
include(":core:core-logging")
include(":core:core-security")
include(":core:core-network")
include(":core:core-database")
include(":core:core-ui")
include(":core:core-mcp")

// browser
include(":browser:browser-engine")
include(":browser:browser-tabs")
include(":browser:browser-history")
include(":browser:browser-bookmarks")
include(":browser:browser-ui")

// devtools
include(":devtools:devtools-protocol")
include(":devtools:devtools-network")
include(":devtools:devtools-console")
include(":devtools:devtools-dom")
include(":devtools:devtools-debugger")
include(":devtools:devtools-storage")
include(":devtools:devtools-performance")

// javascript
include(":javascript:js-parser")
include(":javascript:js-analysis")
include(":javascript:js-runtime")

// hook
include(":hook:hook-engine")

// mcp
include(":mcp:mcp-server")
include(":mcp:mcp-tools")
include(":mcp:mcp-resources")
include(":mcp:mcp-prompts")

// workspace
include(":workspace:workspace-core")
include(":workspace:workspace-ui")
