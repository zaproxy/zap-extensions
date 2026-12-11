// GraphQL Test add-on.

// The Authentication Helper test add-on, for the header based session management (Authentication
// Helper add-on) and the shared script which checks the authentication reports.
dependencies {
    zapAddOn(project(":addOns:authhelper:authhelperTest"))
}

zapAddOn {
    manifest {
        dependencies {
            addOns {
                register("authhelperTest") {
                    version.set(">=0.0.1")
                }
            }
        }
    }
}
