package app.morphe.patches.mattermost

import java.security.KeyStore
import java.security.cert.CertificateFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/**
 * Mattermost строит свой trust-менеджер из AndroidCAStore (системные + пользовательские корни)
 * и игнорирует network_security_config приложения — см. TrustManagerHelper.buildTrustManager()
 * в @mattermost/react-native-network-client. Патч подменяет вход buildTrustManager() на этот
 * инжектор: копирует AndroidCAStore в композитный BKS-стор, добавляет сертификаты Минцифры
 * из res/raw и строит менеджер из него.
 *
 * Context проставляется в конструкторе NetworkClient (см. GosuslugiTrustPatch) как Object —
 * методы getResources/getPackageName/getIdentifier вызываются рефлексией, чтобы патч-джар
 * не тянул android.jar в D8-вход (конфликт java.lang.String с bootclasspath).
 */
object GosuslugiTrustInjector {

    @JvmField
    var ctx: Any? = null

    @JvmStatic
    fun buildTrustManager(): X509TrustManager = try {
        val context = ctx ?: return defaultTrustManager()
        val res = context.javaClass.getMethod("getResources").invoke(context)
        val pkg = context.javaClass.getMethod("getPackageName").invoke(context) as String
        val getIdentifier = res.javaClass.getMethod(
            "getIdentifier", String::class.java, String::class.java, String::class.java
        )
        val openRaw = res.javaClass.getMethod("openRawResource", Int::class.javaPrimitiveType)

        val caStore = KeyStore.getInstance("AndroidCAStore").apply { load(null) }
        val composite = KeyStore.getInstance("BKS").apply { load(null, null) }

        val aliases = caStore.aliases()
        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            val cert = caStore.getCertificate(alias) ?: continue
            composite.setCertificateEntry(alias, cert)
        }

        for (name in GosuslugiCerts.rawNames) {
            val id = getIdentifier.invoke(res, name, "raw", pkg) as Int
            if (id == 0) continue
            openRaw.invoke(res, id).let { stream ->
                (stream as java.io.InputStream).use { input ->
                    val cert = CertificateFactory.getInstance("X.509").generateCertificate(input)
                    composite.setCertificateEntry(name, cert)
                }
            }
        }

        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(composite) }
            .trustManagers
            .filterIsInstance<X509TrustManager>()
            .first()
    } catch (_: Throwable) {
        defaultTrustManager()
    }

    private fun defaultTrustManager(): X509TrustManager =
        TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
            .apply { init(null as KeyStore?) }
            .trustManagers
            .filterIsInstance<X509TrustManager>()
            .first()
}