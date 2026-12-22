package app.morphe.patches.mattermost

import java.io.InputStream
import java.security.KeyStore
import java.security.cert.CertificateFactory
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

object GosuslugiTrustInjector {

    @JvmStatic
    fun buildTrustManager(): X509TrustManager {
        val app: Any? = try {
            val at = Class.forName("android.app.ActivityThread")
            at.getMethod("currentApplication").invoke(null)
        } catch (_: Throwable) { null }

        if (app == null) return defaultTrustManager()

        return try {
            val resources: Any = app.javaClass.getMethod("getResources").invoke(app)
            val pkg: String = app.javaClass.getMethod("getPackageName").invoke(app) as String

            val caStore = KeyStore.getInstance("AndroidCAStore")
            caStore.load(null, null)

            val composite = KeyStore.getInstance("BKS")
            composite.load(null, null)

            val aliases = caStore.aliases()
            while (aliases.hasMoreElements()) {
                val alias = aliases.nextElement() as String
                val cert = caStore.getCertificate(alias) ?: continue
                composite.setCertificateEntry(alias, cert)
            }

            val cf = CertificateFactory.getInstance("X.509")
            val resClass = resources.javaClass
            val getIdentifier = resClass.getMethod("getIdentifier", String::class.java, String::class.java, String::class.java)
            val openRaw = resClass.getMethod("openRawResource", Integer.TYPE)

            for (name in GosuslugiCerts.rawNames) {
                try {
                    val resIdObj = getIdentifier.invoke(resources, name, "raw", pkg)
                    val resId = (resIdObj as Number).toInt()
                    if (resId == 0) continue
                    val rawStream = openRaw.invoke(resources, resId) as InputStream
                    val cert = cf.generateCertificate(rawStream)
                    composite.setCertificateEntry(name, cert)
                } catch (_: Throwable) {}
            }

            val alg = TrustManagerFactory.getDefaultAlgorithm()
            val tmf = TrustManagerFactory.getInstance(alg)
            tmf.init(composite)
            tmf.trustManagers[0] as X509TrustManager
        } catch (_: Throwable) {
            defaultTrustManager()
        }
    }

    private fun defaultTrustManager(): X509TrustManager {
        val alg = TrustManagerFactory.getDefaultAlgorithm()
        val tmf = TrustManagerFactory.getInstance(alg)
        tmf.init(null as KeyStore?)
        return tmf.trustManagers[0] as X509TrustManager
    }
}