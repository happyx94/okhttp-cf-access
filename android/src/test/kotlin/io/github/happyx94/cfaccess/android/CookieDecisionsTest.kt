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
    private val defaultSkew = AccessToken.DEFAULT_SKEW_MILLIS

    private fun b64(s: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray())

    private fun plan(header: String?, refused: Boolean) = startPlan(header, refused, now, defaultSkew)

    private fun jwt(exp: Long, who: String = "a") =
        b64("""{"alg":"RS256"}""") + "." + b64("""{"sub":"$who","exp":$exp}""") + ".c2ln"

    @Test
    fun freshLaunchKeepsAValidCookie() {
        assertFalse(shouldDropJarCookie(AccessToken(jwt(nowS + 3600)), refused = false, nowMillis = now, skewMillis = defaultSkew))
    }

    @Test
    fun refusedTokenIsDropped() {
        assertTrue(shouldDropJarCookie(AccessToken(jwt(nowS + 3600)), refused = true, nowMillis = now, skewMillis = defaultSkew))
    }

    @Test
    fun cookieWithinTheSkewIsDropped() {
        assertTrue(shouldDropJarCookie(AccessToken(jwt(nowS + 10)), refused = false, nowMillis = now, skewMillis = defaultSkew))
    }

    @Test
    fun noCookieNothingToDrop() {
        assertFalse(shouldDropJarCookie(null, refused = true, nowMillis = now, skewMillis = defaultSkew))
    }

    @Test
    fun refusedJwtIsNeverUsable() {
        val old = jwt(nowS + 3600, "old")
        assertNull(usableAccessCookie("CF_Authorization=$old", setOf(old), now, defaultSkew))
    }

    @Test
    fun newJwtIsUsable() {
        val old = jwt(nowS + 3600, "old")
        val new = jwt(nowS + 7200, "new")
        assertEquals(new, usableAccessCookie("x=1; CF_Authorization=$new", setOf(old), now, defaultSkew)?.jwt)
    }

    @Test
    fun leftoverRefusedCookieDoesNotHideAFreshOne() {
        val old = jwt(nowS + 3600, "old")
        val new = jwt(nowS + 7200, "new")
        assertEquals(new, usableAccessCookie("CF_Authorization=$old; CF_Authorization=$new", setOf(old), now, defaultSkew)?.jwt)
    }

    @Test
    fun expiredCookieIsNotUsable() {
        assertNull(usableAccessCookie("CF_Authorization=${jwt(nowS + 5)}", emptySet(), now, defaultSkew))
        assertNull(usableAccessCookie(null, emptySet(), now, defaultSkew))
    }

    @Test
    fun aBrokenFirstValueDoesNotHideTheNext() {
        val good = jwt(nowS + 3600, "good")
        assertEquals(good, usableAccessCookie("CF_Authorization=notajwt; CF_Authorization=$good", emptySet(), now, defaultSkew)?.jwt)
    }

    @Test
    fun firstAccessCookieReturnsAnExpiredOneSoItCanBeDropped() {
        val expired = jwt(nowS - 60)
        assertEquals(expired, firstAccessCookie("x=1; CF_Authorization=$expired")?.jwt)
        assertTrue(shouldDropJarCookie(firstAccessCookie("CF_Authorization=$expired"), refused = false, nowMillis = now, skewMillis = defaultSkew))
    }

    @Test
    fun firstAccessCookieSkipsABrokenValue() {
        val good = jwt(nowS + 3600, "good")
        assertEquals(good, firstAccessCookie("CF_Authorization=notajwt; CF_Authorization=$good")?.jwt)
        assertNull(firstAccessCookie("x=1"))
        assertNull(firstAccessCookie(null))
    }

    @Test
    fun aLargerSkewDropsACookieTheDefaultWouldKeep() {
        val fourMinutesLeft = AccessToken(jwt(nowS + 240))
        assertFalse(shouldDropJarCookie(fourMinutesLeft, refused = false, nowMillis = now, skewMillis = defaultSkew))
        assertTrue(shouldDropJarCookie(fourMinutesLeft, refused = false, nowMillis = now, skewMillis = 300_000))
    }

    @Test
    fun aLargerSkewRejectsACookieTheInterceptorWouldDrop() {
        val c = jwt(nowS + 240)
        assertEquals(c, usableAccessCookie("CF_Authorization=$c", emptySet(), now, defaultSkew)?.jwt)
        assertNull(usableAccessCookie("CF_Authorization=$c", emptySet(), now, skewMillis = 300_000))
    }

    @Test
    fun webViewDecisionsMatchTheInterceptorForTheSameSkew() {
        for (skew in listOf(0L, 30_000L, 300_000L, 3_600_000L)) {
            // skew / 1000 is the exact boundary: a cookie with exactly the skew left counts as expired.
            for (left in listOf(1L, 29L, 31L, 240L, 299L, 301L, 3_599L, 3_601L, skew / 1000)) {
                val token = AccessToken(jwt(nowS + left))
                val coreDrops = token.isExpired(now, skew)
                assertEquals("skew=$skew left=$left", coreDrops, shouldDropJarCookie(token, false, now, skew))
                assertEquals(
                    "skew=$skew left=$left",
                    coreDrops,
                    usableAccessCookie("CF_Authorization=${token.jwt}", emptySet(), now, skew) == null,
                )
            }
        }
    }

    @Test
    fun aHugeSkewDropsEverythingInsteadOfWrapping() {
        val token = AccessToken(jwt(nowS + 3600))
        assertTrue(shouldDropJarCookie(token, refused = false, nowMillis = now, skewMillis = Long.MAX_VALUE))
        assertNull(usableAccessCookie("CF_Authorization=${token.jwt}", emptySet(), now, Long.MAX_VALUE))
    }

    @Test
    fun aRefusalRefusesEveryCopyNotJustTheFirst() {
        // Two cookies reach the host: its own and one set for a parent domain. Access refused one of them, and the
        // challenge doesn't say which. The delete removes the host cookie; the parent-domain one must not be accepted.
        val host = jwt(nowS + 3600, "host")
        val parent = jwt(nowS + 3600, "parent")
        val p = plan("CF_Authorization=$host; CF_Authorization=$parent", refused = true)
        assertTrue(p.drop)
        assertEquals(setOf(host, parent), p.refusedJwts)
        assertNull(usableAccessCookie("CF_Authorization=$parent", p.refusedJwts, now, defaultSkew))
        val fresh = jwt(nowS + 7200, "fresh")
        val later = "CF_Authorization=$parent; CF_Authorization=$fresh"
        assertEquals(fresh, usableAccessCookie(later, p.refusedJwts, now, defaultSkew)?.jwt)
    }

    @Test
    fun aStaleCopyDoesNotDropAGoodCookie() {
        // A nearly expired parent-domain copy comes first; the good host cookie must be kept and used.
        val stale = jwt(nowS + 10, "stale")
        val good = jwt(nowS + 3600, "good")
        val header = "CF_Authorization=$stale; CF_Authorization=$good"
        val p = plan(header, refused = false)
        assertFalse(p.drop)
        assertTrue(p.refusedJwts.isEmpty())
        assertEquals(good, usableAccessCookie(header, p.refusedJwts, now, defaultSkew)?.jwt)
    }

    @Test
    fun startPlanMatchesTheSingleCookieRules() {
        val fresh = jwt(nowS + 3600)
        val stale = jwt(nowS + 10)
        assertFalse(plan("CF_Authorization=$fresh", refused = false).drop)
        assertTrue(plan("CF_Authorization=$stale", refused = false).drop)
        assertTrue(plan("CF_Authorization=$stale; CF_Authorization=${jwt(nowS - 60)}", refused = false).drop)
        val refused = plan("x=1; CF_Authorization=$fresh", refused = true)
        assertTrue(refused.drop)
        assertEquals(setOf(fresh), refused.refusedJwts)
        for (header in listOf(null, "", "x=1", "CF_Authorization=notajwt")) {
            for (r in listOf(false, true)) {
                val p = plan(header, refused = r)
                assertFalse("$header $r", p.drop)
                assertTrue("$header $r", p.refusedJwts.isEmpty())
            }
        }
    }

    @Test
    fun aBrokenValueIsNeverRefusedOrCounted() {
        val good = jwt(nowS + 3600, "good")
        val p = plan("CF_Authorization=notajwt; CF_Authorization=$good", refused = true)
        assertEquals(setOf(good), p.refusedJwts)
        assertFalse(plan("CF_Authorization=notajwt; CF_Authorization=$good", refused = false).drop)
    }
}
