package com.rays.connect.vpn

import org.junit.Assert.*
import org.junit.Test

class ApplicationRoutingPolicyTest {
    private val own = "com.rays.connect"
    @Test fun policiesKeepTransportOutsideVpn() {
        assertEquals("all", ApplicationRoutingPolicy.create("all", emptyList(), own).mode)
        assertEquals(listOf("org.example.app"), ApplicationRoutingPolicy.create("include", listOf("org.example.app"), own).applications)
        assertEquals("exclude", ApplicationRoutingPolicy.create("exclude", listOf("org.example.app"), own).mode)
    }
    @Test fun rejectsInvalidOrAmbiguousPolicies() {
        listOf(
            "include" to emptyList(),
            "all" to listOf("org.example.app"),
            "include" to listOf(own),
            "exclude" to listOf(own),
            "exclude" to listOf("org.example.app", "org.example.app"),
            "exclude" to listOf("org.example.app "),
            "exclude" to listOf("org/example/app"),
            "unknown" to emptyList(),
            "exclude" to (1..65).map { "org.example.app$it" },
        ).forEach { (mode, apps) ->
            try { ApplicationRoutingPolicy.create(mode, apps, own); fail("Accepted invalid policy") }
            catch (_: IllegalArgumentException) { }
        }
    }
}
