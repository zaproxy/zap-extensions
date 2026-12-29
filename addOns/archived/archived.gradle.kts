import org.zaproxy.gradle.addon.AddOnStatus

description = "Scan rules which have been archived, as they are no longer commonly needed."

zapAddOn {
    addOnName.set("Archived scan rules")
    addOnStatus.set(AddOnStatus.RELEASE)

    manifest {
        author.set("ZAP Dev Team")
        url.set("https://www.zaproxy.org/docs/desktop/addons/archived/")
        bundle {
            baseName.set("org.zaproxy.addon.archived.resources.Messages")
            prefix.set("archived")
        }
        helpSet {
            baseName.set("org.zaproxy.addon.archived.resources.help%LC%.helpset")
            localeToken.set("%LC%")
        }
        dependencies {
            addOns {
                register("commonlib") {
                    version.set(">= 1.40.0 & < 2.0.0")
                }
            }
        }
    }
}

crowdin {
    configuration {
        val resourcesPath = "org/zaproxy/addon/${zapAddOn.addOnId.get()}/resources/"
        tokens.put("%messagesPath%", resourcesPath)
        tokens.put("%helpPath%", resourcesPath)
    }
}

dependencies {
    zapAddOn("commonlib")

    testImplementation(project(":testutils"))
}
