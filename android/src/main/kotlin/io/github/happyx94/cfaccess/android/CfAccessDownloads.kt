// Copyright 2026 Lu Labs (happyx94)
// SPDX-License-Identifier: Apache-2.0

@file:JvmName("CfAccessDownloads")

package io.github.happyx94.cfaccess.android

import android.app.DownloadManager
import android.net.Uri
import io.github.happyx94.cfaccess.CfAccess
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/**
 * A `DownloadManager` request for [uri] with the Access headers for that URI already added (see
 * [CfAccess.credentialHeaders]), so a download from a protected host isn't answered with the Access login page. A URI
 * the [CfAccess] doesn't cover gets a plain request.
 *
 * By default only the user's sign-in token is sent, not the [io.github.happyx94.cfaccess.ServiceToken]. Set
 * [includeServiceToken] if you really need it, and read the caveats below first.
 *
 * What to know about `DownloadManager`:
 * - It saves request headers, unencrypted, in the system download database until the download is removed.
 * - It can't run a sign-in. The token is captured now, and a queued download (Wi-Fi only, after a reboot) may start
 *   after it has expired. Either way you get the login page HTML instead of the file; check the result's MIME type.
 * - It follows redirects itself and sends the headers again on every hop, to any host and over plain HTTP. When the
 *   token is missing or rejected that includes the Access login page.
 *
 * May read the token store, so call it off the main thread if your store does disk I/O.
 */
@JvmOverloads
public fun CfAccess.downloadRequest(uri: Uri, includeServiceToken: Boolean = false): DownloadManager.Request {
    val request = DownloadManager.Request(uri)
    val url = uri.toString().toHttpUrlOrNull() ?: return request
    val headers = credentialHeaders(url, includeServiceToken)
    for (i in 0 until headers.size) {
        request.addRequestHeader(headers.name(i), headers.value(i))
    }
    return request
}
