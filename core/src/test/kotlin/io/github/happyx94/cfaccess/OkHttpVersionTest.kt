// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import org.junit.Assert.assertTrue
import org.junit.Test

class OkHttpVersionTest {
    /** Records which OkHttp the suite ran against (CI runs it with 4.12 and 5.x). */
    @Test
    fun reportsOkHttpVersion() {
        val v = okhttp3.OkHttp.VERSION
        println("OKHTTP_VERSION=$v")
        assertTrue(v.startsWith("4.") || v.startsWith("5."))
    }
}
