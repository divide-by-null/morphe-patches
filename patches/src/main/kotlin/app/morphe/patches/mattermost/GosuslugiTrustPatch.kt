package app.morphe.patches.mattermost

import app.morphe.patcher.patch.resourcePatch
import app.morphe.patches.mattermost.shared.Constants.COMPATIBILITY_MATTERMOST
import java.util.Base64

/**
 * Добавляет корневые сертификаты Russian Trusted Root CA (Минцифры) в
 * network_security_config приложения Mattermost — доверие только этому приложению,
 * системный стор не трогается. Нужно для перехвата TLS на ТСПУ (Госуслуги и прочее).
 */
internal val gosuslugiTrustPatch = resourcePatch(
    name = "Gosuslugi TSPU trust",
    description = "Доверие цепочке Russian Trusted Root CA (Минцифры) в Mattermost — для TLS-перехвата на ТСПУ.",
    default = true,
) {
    compatibleWith(COMPATIBILITY_MATTERMOST)

    execute {
        // decode("res/**") стейджит все ресурсы в apk/resources/package_N/res/.
        decode("res/**")

        // Реальное дерево ресурсов APK живёт в apk/resources/package_N/res/ (не в workspace/res).
        val resourcesRoot = fileWorkspace.parentFile.resolve("apk/resources")
        val pkg = resourcesRoot.listFiles()?.firstOrNull { it.isDirectory }
            ?: error("Нет каталога ресурсов APK")

        fun writePem(name: String, b64: String) {
            val rawDir = pkg.resolve("res/raw")
            rawDir.mkdirs()
            rawDir.resolve("$name.pem").writeBytes(Base64.getDecoder().decode(b64))
        }

        writePem("gosuslugi_russian_trusted_root_ca", GosuslugiCerts.gosuslugiRootCaPem)
        writePem("gosuslugi_russian_trusted_sub_ca", GosuslugiCerts.gosuslugiSubCaPem)
        writePem("gosuslugi_russian_trusted_sub_ca_2024", GosuslugiCerts.gosuslugiSubCa2024Pem)

        // Релизный APK может использовать укорочённые имена ресурсов (res/8G.xml) —
        // сначала стандартный путь, потом скан по содержимому.
        val nscPath = listOf("res/xml/network_security_config.xml")
            .firstOrNull { pkg.resolve(it).exists() }
            ?: pkg.resolve("res").listFiles { _, n -> n.endsWith(".xml") }
                ?.firstOrNull { it.readText().contains("<network-security-config") }
                ?.let { "res/${it.name}" }
            ?: error("network_security_config не найден в res/")

        val doc = document(nscPath)
        val anchors = doc.getElementsByTagName("trust-anchors").item(0)
            ?: error("В network_security_config нет <trust-anchors>")

        fun anchor(name: String) = doc.createElement("certificates").apply {
            setAttribute("src", "@raw/$name")
        }

        anchors.appendChild(anchor("gosuslugi_russian_trusted_root_ca"))
        anchors.appendChild(anchor("gosuslugi_russian_trusted_sub_ca"))
        anchors.appendChild(anchor("gosuslugi_russian_trusted_sub_ca_2024"))

        doc.close() // Записывает изменённый XML обратно в файл.
    }
}