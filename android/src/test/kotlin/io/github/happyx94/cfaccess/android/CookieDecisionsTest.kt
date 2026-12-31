// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess.android

import io.github.happyx94.cfaccess.AccessToken
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class CookieDecisionsTest {
    private val now = 1_800_000_000_000L
    private val nowS = now / 1000

    private fun b64(s: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray())

    private fun jwt(exp: Long, who: String = "a") =
        b64("""{"alg":"RS256"}""") + "." + b64("""{"sub":"$who","exp":$exp}""") + ".c2ln"

    @Test
    fun freshLaunchKeepsAValidCookie() {
        assertFalse(shouldDropJarCookie(AccessToken(jwt(nowS + 3600)), refused = false, nowMillis = now))
    }

    @Test
    fun refusedTokenIsDropped() {
        assertTrue(shouldDropJarCookie(AccessToken(jwt(nowS + 3600)), refused = true, nowMillis = now))
    }

    @Test
    fun cookieWithinTheSkewIsDropped() {
        assertTrue(shouldDropJarCookie(AccessToken(jwt(nowS + 10)), refused = false, nowMillis = now))
    }

    @Test
    fun noCookieNothingToDrop() {
        assertFalse(shouldDropJarCookie(null, refused = true, nowMillis = now))
    }

    @Test
    fun refusedJwtIsNeverUsable() {
        val old = jwt(nowS + 3600, "old")
        assertNull(usableAccessCookie("CF_Authorization=$old", old, now))
    }

    @Test
    fun newJwtIsUsable() {
        val old = jwt(nowS + 3600, "old")
        val new = jwt(nowS + 7200, "new")
        assertEquals(new, usableAccessCookie("x=1; CF_Authorization=$new", old, now)?.jwt)
    }

    @Test
    fun leftoverRefusedCookieDoesNotHideAFreshOne() {
        val old = jwt(nowS + 3600, "old")
        val new = jwt(nowS + 7200, "new")
        assertEquals(new, usableAccessCookie("CF_Authorization=$old; CF_Authorization=$new", old, now)?.jwt)
    }

    @Test
    fun expiredCookieIsNotUsable() {
        assertNull(usableAccessCookie("CF_Authorization=${jwt(nowS + 5)}", null, now))
        assertNull(usableAccessCookie(null, null, now))
    }

    @Test
    fun aBrokenFirstValueDoesNotHideTheNext() {
        val good = jwt(nowS + 3600, "good")
        assertEquals(good, usableAccessCookie("CF_Authorization=notajwt; CF_Authorization=$good", null, now)?.jwt)
    }
}
