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
        // decode("res/**") стейджит ресурсы и возвращает их пути относительно корня
        // стейдженного дерева APK — именно оно потом пакуется. Корень ищем по факту:
        // первый каталог (среди родителей workspace и детей apk/resources), в котором
        // лежит хотя бы один стейдженный ресурс.
        val decoded = decode("res/**")
        val candidates = buildList {
            fileWorkspace.parentFile?.resolve("apk/resources")?.listFiles()
                ?.filter { it.isDirectory }?.let(::addAll)
            add(fileWorkspace)
            generateSequence(fileWorkspace.parentFile) { it.parentFile }.forEach(::add)
        }
        val resourcesRoot = candidates.firstOrNull { dir ->
            decoded.any { rel -> dir.resolve(rel).exists() }
        } ?: error("Не найдено стейдженное дерево ресурсов APK (ожидал res/**)")

        // Имя raw-ресурса и PEM-константа живут в одном месте — рассинхрон невозможен.
        val certs = listOf(
            "gosuslugi_russian_trusted_root_ca" to GosuslugiCerts.gosuslugiRootCaPem,
            "gosuslugi_russian_trusted_sub_ca" to GosuslugiCerts.gosuslugiSubCaPem,
            "gosuslugi_russian_trusted_sub_ca_2024" to GosuslugiCerts.gosuslugiSubCa2024Pem,
        )

        val rawDir = resourcesRoot.resolve("res/raw").apply { mkdirs() }
        certs.forEach { (name, pem) ->
            rawDir.resolve("$name.pem").writeBytes(Base64.getDecoder().decode(pem))
        }

        // Релизный APK может использовать укорочённые имена ресурсов (res/8G.xml) —
        // сначала стандартный путь, потом скан по содержимому.
        val nscRel = "res/xml/network_security_config.xml"
            .takeIf { resourcesRoot.resolve(it).exists() }
            ?: resourcesRoot.resolve("res").listFiles { _, n -> n.endsWith(".xml") }
                ?.firstOrNull { it.readText().contains("<network-security-config") }
                ?.let { "res/${it.name}" }
            ?: error("network_security_config не найден в ${resourcesRoot.resolve("res")}")

        val doc = document(nscRel)
        val anchors = doc.getElementsByTagName("trust-anchors").item(0)
            ?: error("В network_security_config нет <trust-anchors>")

        certs.forEach { (name, _) ->
            anchors.appendChild(doc.createElement("certificates").apply {
                setAttribute("src", "@raw/$name")
            })
        }

        doc.close() // Записывает изменённый XML обратно в файл.
    }
}