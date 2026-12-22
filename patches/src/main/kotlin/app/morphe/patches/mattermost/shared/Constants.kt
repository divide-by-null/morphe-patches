package app.morphe.patches.mattermost.shared

import app.morphe.patcher.patch.ApkFileType
import app.morphe.patcher.patch.AppTarget
import app.morphe.patcher.patch.Compatibility

object Constants {
    val COMPATIBILITY_MATTERMOST = Compatibility(
        name = "Mattermost",
        packageName = "com.mattermost.rnbeta",
        apkFileType = ApkFileType.APK,
        appIconColor = 0xFF1D3B,
        targets = listOf(
            AppTarget(version = "2.47.0"),
        ),
    )
}