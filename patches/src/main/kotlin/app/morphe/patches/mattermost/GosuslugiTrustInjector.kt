package app.morphe.patches.mattermost

import java.io.InputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

object GosuslugiTrustInjector {

    @JvmStatic
    fun buildTrustManager(): X509TrustManager {
        println("[GS] buildTrustManager() ВЫЗВАН")

        val app: Any? = try {
            val at = Class.forName("android.app.ActivityThread")
            val result = at.getMethod("currentApplication").invoke(null)
            println("[GS] ActivityThread.currentApplication() = $result")
            result
        } catch (t: Throwable) {
            println("[GS] currentApplication() ОШИБКА: $t")
            null
        }

        if (app == null) {
            println("[GS] app == null → FALLBACK defaultTrustManager")
            return defaultTrustManager()
        }

        return try {
            val resources: Any = app.javaClass.getMethod("getResources").invoke(app)
            val pkg: String = app.javaClass.getMethod("getPackageName").invoke(app) as String
            println("[GS] resources=$resources, pkg=$pkg")

            val caStore = KeyStore.getInstance("AndroidCAStore")
            caStore.load(null, null)
            println("[GS] AndroidCAStore загружен, алиасов: ${caStore.size()}")

            val composite = KeyStore.getInstance("BKS")
            composite.load(null, null)

            val aliases = caStore.aliases()
            var copied = 0
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement() as String
                val cert = caStore.getCertificate(alias) ?: continue
                composite.setCertificateEntry(alias, cert)
                copied++
            }
            println("[GS] BKS: скопировано $copied алиасов из AndroidCAStore")

            val cf = CertificateFactory.getInstance("X.509")
            val resClass = resources.javaClass
            val getIdentifier = resClass.getMethod("getIdentifier", String::class.java, String::class.java, String::class.java)
            val openRaw = resClass.getMethod("openRawResource", Integer.TYPE)

            var loaded = 0
            for (name in GosuslugiCerts.rawNames) {
                try {
                    val resIdObj = getIdentifier.invoke(resources, name, "raw", pkg)
                    val resId = (resIdObj as Number).toInt()
                    println("[GS] getIdentifier($name, raw, $pkg) = $resId")
                    if (resId == 0) { println("[GS]   → resId=0, ПРОПУСК"); continue }
                    val rawStream = openRaw.invoke(resources, resId) as InputStream
                    val cert = cf.generateCertificate(rawStream)
                    composite.setCertificateEntry(name, cert)
                    loaded++
                    println("[GS]   → сертификат загружен: ${(cert as? java.security.cert.X509Certificate)?.subjectX500Principal ?: cert.type}")
                } catch (t: Throwable) {
                    println("[GS]   → ОШИБКА загрузки $name: $t")
                }
            }
            println("[GS] PEM загружено: $loaded/3")

            val alg = TrustManagerFactory.getDefaultAlgorithm()
            println("[GS] TrustManagerFactory алгоритм: $alg")
            val tmf = TrustManagerFactory.getInstance(alg)
            tmf.init(composite)
            val tm = tmf.trustManagers[0] as X509TrustManager
            println("[GS] TrustManager создан: ${tm.javaClass.name}, trusted issuers: ${tm.acceptedIssuers.size}")
            tm
        } catch (t: Throwable) {
            println("[GS] buildTrustManager() ИСКЛЮЧЕНИЕ → FALLBACK: $t")
            t.printStackTrace()
            defaultTrustManager()
        }
    }

    private fun defaultTrustManager(): X509TrustManager {
        val alg = TrustManagerFactory.getDefaultAlgorithm()
        val tmf = TrustManagerFactory.getInstance(alg)
        tmf.init(null as KeyStore?)
        val tm = tmf.trustManagers[0] as X509TrustManager
        println("[GS] defaultTrustManager: ${tm.javaClass.name}, issuers: ${tm.acceptedIssuers.size}")
        return tm
    }
}