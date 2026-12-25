package org.civicmesh.trustca;

import java.net.http.HttpClient;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;

/** HTTPS clients that trust one root and nothing else, optionally presenting a client certificate. */
public final class TestHttps {

    private TestHttps() {}

    public static HttpClient anonymous(X509Certificate root) {
        return client(context(root, null), "TLSv1.3");
    }

    public static HttpClient withCertificate(X509Certificate root, PrivateKey key, X509Certificate... chain) {
        return client(context(root, key, chain), "TLSv1.3");
    }

    public static HttpClient client(SSLContext context, String protocol) {
        SSLParameters parameters = context.getDefaultSSLParameters();
        parameters.setProtocols(new String[] {protocol});
        return HttpClient.newBuilder()
                .sslContext(context)
                .sslParameters(parameters)
                .build();
    }

    public static SSLContext context(X509Certificate root, PrivateKey key, X509Certificate... chain) {
        try {
            KeyStore trusted = emptyStore();
            trusted.setCertificateEntry("root", root);
            TrustManagerFactory trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            trust.init(trusted);
            KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
            KeyStore own = emptyStore();
            if (key != null) {
                own.setKeyEntry("client", key, new char[0], chain);
            }
            keys.init(own, new char[0]);
            SSLContext context = SSLContext.getInstance("TLS");
            context.init(keys.getKeyManagers(), trust.getTrustManagers(), null);
            return context;
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static KeyStore emptyStore() throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        return store;
    }
}
