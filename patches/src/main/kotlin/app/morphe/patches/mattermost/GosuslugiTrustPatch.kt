package app.morphe.patches.mattermost

import app.morphe.patcher.patch.mutableClassDefBy
import app.morphe.patcher.patch.resourcePatch
import app.morphe.patcher.util.smali.toInstruction
import java.io.File
import java.io.InputStream

val GosuslugiTrustPatch = resourcePatch(
    name = "GosuslugiTrust",
    description = "Доверие цепочке Госуслуг/ТСПУ: NSC-якоря + подмена TrustManagerHelper",
    default = false
) {
    execute {
        // --- Ресурсы: NSC-якоря + PEM ---
        val decodedPaths = decode("res/**")
        println("[PATCH] decode('res/**') → ${decodedPaths.size} файлов")

        // Ищем NSC среди декодированных путей
        var nscPath: String? = null
        for (p in decodedPaths) {
            val f = File(p)
            if (!f.isFile) continue
            try {
                if (f.readText().contains("<network-security-config")) {
                    nscPath = p
                    break
                }
            } catch (_: Exception) {}
        }

        // Не нашли среди декодированных — ищем по всему morphe-temporary-files
        if (nscPath == null) {
            val tempRoot = File("morphe-temporary-files")
            if (tempRoot.exists()) {
                nscPath = tempRoot.walkTopDown().filter { it.isFile }.firstOrNull {
                    try { it.readText().contains("<network-security-config") } catch (_: Exception) { false }
                }?.absolutePath
            }
        }

        val nscFile = nscPath?.let { File(it) }
            ?: error("network_security_config не найден ни в decode, ни в morphe-temporary-files")
        println("[PATCH] NSC найден: ${nscFile.absolutePath}")

        // PEM-ы пишем в тот же корень, где лежит NSC (рядом с res/)
        val resRoot = nscFile.parentFile?.parentFile ?: nscFile.parentFile!!
        val rawDir = resRoot.resolve("raw").apply { mkdirs() }
        println("[PATCH] res/raw → ${rawDir.absolutePath}")

        val certs: Map<String, String> = mapOf(
            "gosuslugi_russian_trusted_root_ca" to GosuslugiCerts.gosuslugiRootCaPem,
            "gosuslugi_russian_trusted_sub_ca" to GosuslugiCerts.gosuslugiSubCaPem,
            "gosuslugi_russian_trusted_sub_ca_2024" to GosuslugiCerts.gosuslugiSubCa2024Pem,
        )
        for ((name, pem) in certs) {
            val bytes = java.util.Base64.getMimeDecoder().decode(pem)
            rawDir.resolve("$name.pem").writeBytes(bytes)
            println("[PATCH] записан PEM: $name.pem (${bytes.size} б)")
        }

        // Модифицируем NSC: добавляем якоря в trust-anchors
        var xml = nscFile.readText()
        val anchors = certs.keys.joinToString("\n        ") {
            "        <certificates src=\"@raw/$it\"/>"
        }
        xml = xml.replace(Regex("(<trust-anchors[^>]*>)"), "$1\n$anchors")
        nscFile.writeText(xml)
        println("[PATCH] NSC модифицирован, якоря добавлены")

        // --- Байткод: мини-инъекция в TrustManagerHelper.buildTrustManager() ---
        val tmh = mutableClassDefBy("Lcom/mattermost/networkclient/helpers/TrustManagerHelper;")
        val tmMethod = tmh.methods.first { it.name == "buildTrustManager" }
        val impl = tmMethod.implementation ?: error("buildTrustManager без реализации")

        val callInsn = "invoke-static {}, Lapp/morphe/patches/mattermost/GosuslugiTrustInjector;->buildTrustManager()Ljavax/net/ssl/X509TrustManager;".toInstruction(tmMethod)
        val moveInsn = "move-result-object v0".toInstruction(tmMethod)
        val retInsn = "return-object v0".toInstruction(tmMethod)

        impl.addInstruction(0, retInsn)
        impl.addInstruction(0, moveInsn)
        impl.addInstruction(0, callInsn)
        println("[PATCH] 3 инструкции вставлены в buildTrustManager")

        // --- Принудительно мерджим mpp classes.dex в APK ---
        forceMergeExtensionDex()
    }
}

private fun forceMergeExtensionDex() {
    try {
        val pfKt = Class.forName("app.morphe.patcher.patch.PatchFunctionsKt")
        // currentBytecode — вычисляемое свойство (get() = currentContext.bytecodeContext).
        // Ищем стат-геттер: getCurrentBytecode / getCurrentBytecode$morphe_patches_patches
        val getter = pfKt.declaredMethods.firstOrNull {
            it.name.startsWith("getCurrentBytecode") || it.name.startsWith("currentBytecode")
        } ?: run {
            // Фолбэк: ищем currentContext и берём bytecodeContext напрямую
            val ctxGetter = pfKt.declaredMethods.firstOrNull { it.name.startsWith("getCurrentContext") }
                ?: error("Геттер currentContext не найден, методы: ${pfKt.declaredMethods.map { it.name }}")
            ctxGetter.isAccessible = true
            val ctx = ctxGetter.invoke(null) ?: error("currentContext = null")
            val bpc = ctx.javaClass.getMethod("getBytecodeContext").invoke(ctx)
                ?: error("bytecodeContext = null")
            doMerge(bpc)
            return
        }
        getter.isAccessible = true
        val bpc = getter.invoke(null) ?: error("currentBytecode = null")
        doMerge(bpc)
    } catch (t: Throwable) {
        println("[PATCH] forceMergeExtensionDex ОШИБКА: $t")
        t.cause?.let { println("[PATCH] причина: $it") }
        throw RuntimeException("forceMergeExtensionDex: $t", t)
    }
}

private fun doMerge(bpc: Any) {
    println("[PATCH] BytecodePatchContext получен: ${bpc.javaClass.name}")
    val mergeMethod = bpc.javaClass.getDeclaredMethod("mergeExtensionStream", InputStream::class.java)
    mergeMethod.isAccessible = true

    val dexStream = java.io.ByteArrayInputStream(EmbeddedDex.BYTES)
    println("[PATCH] classes.dex встроен (${EmbeddedDex.BYTES.size} байт)")

    mergeMethod.invoke(bpc, dexStream)
    println("[PATCH] mergeExtensionStream выполнен успешно")
}