package util

import app.morphe.patcher.Patcher
import app.morphe.patcher.PatcherConfig
import app.morphe.patcher.patch.loadPatchesFromJar
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import java.io.File

fun main(args: Array<String>) = runBlocking {
    val apk = File(args[0])
    val out = args.getOrElse(1) { "patched.apk" }
    val mpp = File(args.getOrElse(2) { "patches/build/libs/patches-1.0.11.mpp" })
    val patches = loadPatchesFromJar(setOf(mpp))
    println("Загружено патчей: ${patches.size}")
    patches.forEach { println(" - ${it.name}") }

    Patcher(PatcherConfig(apk, File("morphe-temporary-files"))).use { patcher ->
        patcher += patches
        patcher().toList().forEach { r ->
            println("Патч '${r.patch.name}': ${if (r.exception == null) "OK" else "ОШИБКА: ${r.exception}"}")
        }
        patcher.writeApk(File(out))
    }
    println("Готово: $out (${File(out).length()} байт)")
}