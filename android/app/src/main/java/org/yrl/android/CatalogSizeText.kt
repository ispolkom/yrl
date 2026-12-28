package org.yrl.android

import android.content.Context

/** Same resource and locale path for device and server file labels. */
internal fun Context.catalogSizeLabel(bytes: Long?, exact: Boolean = true): String =
    LocalFilePreview.sizeLabel(bytes, resources.configuration.locales[0],
        resources.getStringArray(R.array.local_files_size_units).toList(),
        getString(R.string.local_files_size_unknown), exact) { value, unit, raw ->
        getString(R.string.local_files_size_display, value, unit, raw)
    }
