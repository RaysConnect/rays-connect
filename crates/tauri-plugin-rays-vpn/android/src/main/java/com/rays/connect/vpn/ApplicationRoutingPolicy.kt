package com.rays.connect.vpn

/** Pure bounded validation; Android Builder owns actual per-UID enforcement. */
internal class ApplicationRoutingPolicy private constructor(
    val mode: String,
    val applications: List<String>,
) {
    companion object {
        fun create(mode: String, applications: List<String>, ownPackage: String): ApplicationRoutingPolicy {
            require(mode in setOf("all", "include", "exclude")) { "Invalid application routing mode" }
            require(applications.size <= 64) { "At most 64 application rules are allowed" }
            require(applications.distinct().size == applications.size) { "Duplicate application rule" }
            require(mode != "all" || applications.isEmpty()) { "All-apps mode cannot contain application rules" }
            require(mode != "include" || applications.isNotEmpty()) { "Select at least one tunneled application" }
            applications.forEach { name ->
                require(name.length <= 255 && name.matches(Regex("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z][A-Za-z0-9_]*)+"))) { "Invalid application package" }
                require(name != ownPackage) { "Rays Connect must remain outside its VPN" }
            }
            return ApplicationRoutingPolicy(mode, applications.toList())
        }
    }
}
