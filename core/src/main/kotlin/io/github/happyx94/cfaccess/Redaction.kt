// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.Headers
import okhttp3.HttpUrl
import java.util.Locale

/**
 * Helpers that keep Cloudflare Access secrets out of logs.
 *
 * Use [SENSITIVE_HEADERS] with OkHttp's `HttpLoggingInterceptor.redactHeader(name)` (or call
 * `HttpLoggingInterceptor.redactCfAccessHeaders()`), and [headersToString] / [redactUrl] in your own logging.
 */
public object Redaction {
    public const val MASK: String = "██"

    /**
     * Request and response headers whose values must never be logged: the service-token secret, the app token in its
     * header and cookie forms, the JWT Access forwards to the origin, cookies in general, and `Authorization`
     * (used by Access's single-header service-token mode).
     */
    @JvmField
    public val SENSITIVE_HEADERS: Set<String> = setOf(
        CfAccess.HEADER_CLIENT_SECRET,
        CfAccess.HEADER_ACCESS_TOKEN,
        "Cf-Access-Jwt-Assertion",
        "Cookie",
        "Set-Cookie",
        "Authorization",
        "Proxy-Authorization",
    )

    private val sensitiveLower = SENSITIVE_HEADERS.map { it.lowercase(Locale.ROOT) }.toSet()

    /** True if [name] is in [SENSITIVE_HEADERS] (case-insensitive). */
    @JvmStatic
    public fun isSensitiveHeader(name: String): Boolean = name.lowercase(Locale.ROOT) in sensitiveLower

    /** `Name: value` lines like [Headers.toString], with sensitive values replaced by [MASK]. */
    @JvmStatic
    public fun headersToString(headers: Headers): String = buildString {
        for (i in 0 until headers.size) {
            val name = headers.name(i)
            append(name).append(": ").append(if (isSensitiveHeader(name)) MASK else headers.value(i)).append('\n')
        }
    }

    /**
     * [url] with its query values masked. Access login URLs carry signed metadata and redirect targets in the query;
     * apps sometimes put tokens there too.
     */
    @JvmStatic
    public fun redactUrl(url: HttpUrl): String {
        if (url.querySize == 0) return url.toString()
        val base = url.newBuilder().query(null).fragment(null).build().toString()
        val q = (0 until url.querySize).joinToString("&") { i ->
            val name = url.queryParameterName(i)
            if (url.queryParameterValue(i) == null) name else "$name=$MASK"
        }
        return "$base?$q"
    }
}
