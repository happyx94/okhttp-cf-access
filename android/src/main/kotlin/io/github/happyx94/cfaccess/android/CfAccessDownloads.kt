// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

@file:JvmName("CfAccessDownloads")

package io.github.happyx94.cfaccess.android

import android.app.DownloadManager
import android.net.Uri
import io.github.happyx94.cfaccess.CfAccess
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/**
 * Adds the Access headers for [uri] (see [CfAccess.credentialHeaders]) to this `DownloadManager` request, so a download
 * from a protected host isn't answered with the Access login page. Pass the same [uri] the request was created with;
 * `DownloadManager.Request` doesn't expose it. Returns true if any header was added.
 *
 * `DownloadManager` can't run a sign-in, so check for a token first (or use a service token): without one, Access
 * redirects the download to its login page and you get that HTML instead of the file.
 *
 * `DownloadManager` follows redirects itself and sends these headers again on every hop, including to another host.
 * Use this only for URLs that stay on the protected host.
 */
public fun DownloadManager.Request.addCfAccessHeaders(cfAccess: CfAccess, uri: Uri): Boolean {
    val url = uri.toString().toHttpUrlOrNull() ?: return false
    val headers = cfAccess.credentialHeaders(url)
    for (i in 0 until headers.size) {
        addRequestHeader(headers.name(i), headers.value(i))
    }
    return headers.size > 0
}
