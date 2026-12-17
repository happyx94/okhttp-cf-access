// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

package io.github.happyx94.cfaccess

import okhttp3.logging.HttpLoggingInterceptor

/**
 * Tells this logging interceptor to hide every header in [Redaction.SENSITIVE_HEADERS]
 * (`CF-Access-Client-Secret`, `cf-access-token`, `Cookie`, `Set-Cookie`, ...).
 *
 * Add the logging interceptor as a **network** interceptor *after* installing [CfAccess] if you want to see the
 * headers this library adds; they are masked either way.
 *
 * Needs `com.squareup.okhttp3:logging-interceptor` on your classpath (this library does not pull it in).
 */
public fun HttpLoggingInterceptor.redactCfAccessHeaders(): HttpLoggingInterceptor {
    for (name in Redaction.SENSITIVE_HEADERS) redactHeader(name)
    return this
}
