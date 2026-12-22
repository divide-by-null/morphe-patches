package app.morphe.patches.mattermost

import app.morphe.patcher.patch.mutableClassDefBy
import app.morphe.patcher.patch.resourcePatch
import app.morphe.patcher.util.smali.toInstruction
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
        // decode("res/**") стейджит ресурсы и возвращает их пути. Конвенция путей зависит
        // от хоста: CLI-драйвер отдаёт "res/..." относительно package_N, Morphe Manager —
        // вероятно "package_N/res/..." относительно apk/resources. Корень стейдженного
        // дерева (= корень document()) ищем BFS-обходом темпа: первый каталог, где
        // лежит decoded[0] ровно тем путём, что вернул decode.
        val decoded = decode("res/**")
        val first = decoded.firstOrNull() ?: error("decode(res/**) вернул пустой список")

        val resourcesRoot = sequenceOf(fileWorkspace.parentFile, fileWorkspace.parentFile?.parentFile)
            .filterNotNull()
            .firstNotNullOfOrNull { root ->
                val queue = ArrayDeque(listOf(root))
                generateSequence { queue.removeFirstOrNull() }.firstOrNull { dir ->
                    dir.resolve(first).exists().also { if (!it) dir.listFiles()?.forEach { f -> if (f.isDirectory) queue.add(f) } }
                }
            }
            ?: error(
                "Не найдено стейдженное дерево ресурсов: decoded[0]=$first, " +
                    "fileWorkspace=${fileWorkspace.absolutePath}, " +
                    "содержимое темпа=${fileWorkspace.parentFile?.listFiles()?.joinToString { it.name }}"
            )

        // Имя raw-ресурса и PEM-константа живут в одном месте — рассинхрон невозможен.
        val certs = listOf(
            "gosuslugi_russian_trusted_root_ca" to GosuslugiCerts.gosuslugiRootCaPem,
            "gosuslugi_russian_trusted_sub_ca" to GosuslugiCerts.gosuslugiSubCaPem,
            "gosuslugi_russian_trusted_sub_ca_2024" to GosuslugiCerts.gosuslugiSubCa2024Pem,
        )

        // Релизный APK может использовать укорочённые имена ресурсов (res/8G.xml) —
        // сначала стандартный путь среди decoded, потом скан по содержимому.
        val nscRel = decoded.firstOrNull {
            it == "res/xml/network_security_config.xml" || it.endsWith("/res/xml/network_security_config.xml")
        } ?: decoded.firstOrNull { rel ->
            resourcesRoot.resolve(rel).takeIf { it.exists() && it.extension == "xml" }
                ?.readText()?.contains("<network-security-config") == true
        } ?: error("network_security_config не найден среди ${decoded.size} ресурсов")

        // PEM-файлы пишем в тот же корень, что и NSC: префикс вида "package_1/" отбрасываем.
        val rawDir = resourcesRoot.resolve(nscRel.substringBefore("res/") + "res/raw").apply { mkdirs() }
        certs.forEach { (name, pem) ->
            rawDir.resolve("$name.pem").writeBytes(Base64.getDecoder().decode(pem))
        }

        val doc = document(nscRel)
        val anchors = doc.getElementsByTagName("trust-anchors").item(0)
            ?: error("В network_security_config нет <trust-anchors>")

        certs.forEach { (name, _) ->
            anchors.appendChild(doc.createElement("certificates").apply {
                setAttribute("src", "@raw/$name")
            })
        }

        doc.close() // Записывает изменённый XML обратно в файл.

        // Mattermost строит свой trust-менеджер из AndroidCAStore и игнорирует NSC приложения
        // (TrustManagerHelper.buildTrustManager в @mattermost/react-native-network-client).
        // Подменяем вход метода: сразу возврат из инжектора, оригинальное тело — мёртвый код.
        val tmh = mutableClassDefBy("Lcom/mattermost/networkclient/helpers/TrustManagerHelper;")
        val tmMethod = tmh.methods.first { it.name == "buildTrustManager" }
        val tmImpl = tmMethod.implementation ?: error("TrustManagerHelper.buildTrustManager без реализации")
        tmImpl.addInstruction(0, "invoke-static {}, Lapp/morphe/patches/mattermost/GosuslugiTrustInjector;->buildTrustManager()Ljavax/net/ssl/X509TrustManager;".toInstruction(tmMethod))
        tmImpl.addInstruction(1, "move-result-object v0".toInstruction(tmMethod))
        tmImpl.addInstruction(2, "return-object v0".toInstruction(tmMethod))

        // Контекст для загрузки PEM из res/raw: проставляем статическое поле инжектора
        // в первичном конструкторе NetworkClient (первый параметр — Context).
        val nc = mutableClassDefBy("Lcom/mattermost/networkclient/NetworkClient;")
        val ctor = nc.methods.firstOrNull { m ->
            m.name == "<init>" && m.parameters.size == 4 && m.parameters[0].type == "Landroid/content/Context;"
        } ?: error("NetworkClient.<init>(Context, ...) не найден")
        val ctorImpl = ctor.implementation ?: error("конструктор NetworkClient без реализации")
        val ctxReg = ctorImpl.registerCount - 4 // параметры — последние 4 регистры; Context — первый
        ctorImpl.addInstruction(0, "sput-object v$ctxReg, Lapp/morphe/patches/mattermost/GosuslugiTrustInjector;->ctx:Ljava/lang/Object;".toInstruction(ctor))
    }
}