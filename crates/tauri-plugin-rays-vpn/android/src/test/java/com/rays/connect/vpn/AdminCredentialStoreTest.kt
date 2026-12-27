package com.rays.connect.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class AdminCredentialStoreTest {
    @Test
    fun normalizesHttpsOriginAndDefaultPort() {
        assertEquals(
            "https://example.com",
            AdminCredentialStore.normalizeOrigin("HTTPS://ExAmPlE.com:443/"),
        )
        assertEquals(
            "https://example.com:8443",
            AdminCredentialStore.normalizeOrigin("https://Example.com:8443"),
        )
    }

    @Test
    fun acceptsLoopbackHttpAndRejectsInsecureRemoteOrigins() {
        assertEquals(
            "http://localhost:8080",
            AdminCredentialStore.normalizeOrigin("http://LOCALHOST:8080"),
        )
        assertThrows(IllegalArgumentException::class.java) {
            AdminCredentialStore.normalizeOrigin("http://example.com")
        }
    }

    @Test
    fun rejectsCredentialsPathsQueriesAndFragmentsInOrigin() {
        for (origin in listOf(
            "https://user@example.com",
            "https://example.com/admin",
            "https://example.com?x=1",
            "https://example.com#section",
        )) {
            assertThrows(IllegalArgumentException::class.java) {
                AdminCredentialStore.normalizeOrigin(origin)
            }
        }
    }
}
