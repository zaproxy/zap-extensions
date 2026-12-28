/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2026 The ZAP Development Team
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.zaproxy.zap.extension.httpsinfo;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.sameInstance;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.zaproxy.zap.extension.httpsinfo.PqcPolicyUnitTest.cert;
import static org.zaproxy.zap.extension.httpsinfo.PqcPolicyUnitTest.cipher;

import com.mps.deepviolet.api.DeepVioletException;
import com.mps.deepviolet.api.ICipherSuite;
import com.mps.deepviolet.api.IEngine;
import com.mps.deepviolet.api.ISession;
import com.mps.deepviolet.api.ISession.SESSION_PROPERTIES;
import com.mps.deepviolet.api.IX509Certificate;
import com.mps.deepviolet.api.tls.ServerHello;
import com.mps.deepviolet.api.tls.ServerKeyExchange;
import com.mps.deepviolet.api.tls.TlsMetadata;
import java.math.BigInteger;
import java.net.URI;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAParams;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.List;
import javax.security.auth.x500.X500Principal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.ChainCertificate;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.KeyExchange;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.PqKeyExchange;
import org.zaproxy.zap.testutils.TestUtils;

/** Unit tests for {@link TlsInventory}. */
class TlsInventoryUnitTest extends TestUtils {

    private static final String NL = System.lineSeparator();

    private IEngine engine;
    private ISession session;

    @BeforeEach
    void setUp() {
        mockMessages(new ExtensionHttpsInfo());
        engine = mock();
        session = mock();
        lenient().when(engine.getSession()).thenReturn(session);
    }

    @Test
    void shouldCreateFromEngine() throws Exception {
        // Given
        given(session.getSessionPropertyValue(SESSION_PROPERTIES.NEGOTIATED_PROTOCOL))
                .willReturn("TLSv1.2");
        given(session.getSessionPropertyValue(SESSION_PROPERTIES.NEGOTIATED_CIPHER_SUITE))
                .willReturn("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256(0xc02f)");
        ICipherSuite cipher = cipherSuite("TLS_RSA_WITH_3DES_EDE_CBC_SHA(0xa)", "WEAK", "TLSv1.2");
        given(engine.getCipherSuites()).willReturn(new ICipherSuite[] {cipher, cipher});
        IX509Certificate leaf = certificate("CN=leaf", "RSA", 2048, null, false);
        IX509Certificate intermediate = certificate("CN=ca", "EC", 384, "secp384r1", false);
        given(leaf.getCertificateChain()).willReturn(new IX509Certificate[] {leaf, intermediate});
        given(engine.getCertificate()).willReturn(leaf);
        ServerKeyExchange keyExchange = mock();
        given(keyExchange.getKexType()).willReturn(ServerKeyExchange.KexType.DHE);
        given(keyExchange.getDhPrimeSizeBits()).willReturn(1024);
        TlsMetadata metadata = mock();
        given(metadata.getServerKeyExchange()).willReturn(keyExchange);
        given(engine.getTlsMetadata()).willReturn(metadata);
        given(engine.getPqKeyExchangeGroups()).willReturn(List.of("X25519MLKEM768"));
        given(engine.getPqKeyExchangePreferred()).willReturn(false);
        given(engine.getPqPreferredGroup()).willReturn("X25519");

        // When
        TlsInventory inventory = TlsInventory.from("example.com:443", engine);

        // Then
        assertThat(inventory.hostAndPort(), is(equalTo("example.com:443")));
        assertThat(inventory.negotiatedProtocol(), is(equalTo("TLSv1.2")));
        assertThat(
                inventory.negotiatedCipherSuite(),
                is(equalTo("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")));
        assertThat(inventory.cipherSuites().size(), is(equalTo(1)));
        ICipherSuite cipherSuite = inventory.cipherSuites().get(0);
        assertThat(cipherSuite.getSuiteName(), is(equalTo("TLS_RSA_WITH_3DES_EDE_CBC_SHA")));
        assertThat(cipherSuite.getStrengthEvaluation(), is(equalTo("WEAK")));
        assertThat(cipherSuite.getHandshakeProtocol(), is(equalTo("TLSv1.2")));
        assertThat(
                inventory.certificateChain(),
                contains(
                        new ChainCertificate(
                                "CN=leaf",
                                "CN=issuer",
                                "RSA",
                                2048,
                                null,
                                "SHA256withRSA",
                                false,
                                "2030"),
                        new ChainCertificate(
                                "CN=ca",
                                "CN=issuer",
                                "EC",
                                384,
                                "secp384r1",
                                "SHA256withRSA",
                                false,
                                "2030")));
        assertThat(inventory.keyExchange(), is(equalTo(new KeyExchange("DHE", 1024, null))));
        assertThat(
                inventory.pqKeyExchange(),
                is(equalTo(new PqKeyExchange(List.of("X25519MLKEM768"), false, "X25519"))));
        assertThat(inventory.certificate(), is(sameInstance(leaf)));
        verify(engine).getCertificate();
    }

    @ParameterizedTest
    @CsvSource({
        "0x001d, ECDHE, 0, x25519",
        "0x0017, ECDHE, 0, secp256r1",
        "0x11ec, PQC, 0, X25519MLKEM768",
        "0x0201, PQC, 0, MLKEM768",
        "0x0100, DHE, 2048, ",
        "0x0104, DHE, 8192, "
    })
    void shouldGetTls13KeyExchangeFromKeyShareGroup(
            String group, String type, int dhKeySize, String ecCurve) throws Exception {
        // Given
        TlsMetadata metadata = tls13Metadata(Integer.decode(group));
        given(engine.getTlsMetadata()).willReturn(metadata);

        // When
        TlsInventory inventory = TlsInventory.from("example.com:443", engine);

        // Then
        assertThat(inventory.keyExchange(), is(equalTo(new KeyExchange(type, dhKeySize, ecCurve))));
    }

    @ParameterizedTest
    @ValueSource(ints = {-1, 0x6399})
    void shouldNotGetTls13KeyExchangeForUnknownKeyShareGroup(int group) throws Exception {
        // Given
        TlsMetadata metadata = tls13Metadata(group);
        given(engine.getTlsMetadata()).willReturn(metadata);

        // When
        TlsInventory inventory = TlsInventory.from("example.com:443", engine);

        // Then
        assertThat(inventory.keyExchange(), is(nullValue()));
    }

    @Test
    void shouldGetDsaKeySizeFromTlsMetadataCertificates() throws Exception {
        // Given
        IX509Certificate leaf = certificate("CN=leaf", "DSA", 3552, null, false);
        given(engine.getCertificate()).willReturn(leaf);
        TlsMetadata metadata = mock();
        X509Certificate otherCert = x509Certificate("CN=other", mock(RSAPublicKey.class));
        X509Certificate leafCert = x509Certificate("CN=leaf", dsaPublicKey(1024));
        given(metadata.getCertificateChain()).willReturn(List.of(otherCert, leafCert));
        given(engine.getTlsMetadata()).willReturn(metadata);

        // When
        TlsInventory inventory = TlsInventory.from("example.com:443", engine);

        // Then
        assertThat(inventory.certificateChain().get(0).keySize(), is(equalTo(1024)));
    }

    @Test
    void shouldNotUseDeepVioletDsaKeySizeIfNotInTlsMetadata() throws Exception {
        // Given
        IX509Certificate leaf = certificate("CN=leaf", "DSA", 3552, null, false);
        IX509Certificate intermediate = certificate("CN=ca", "RSA", 2048, null, false);
        given(leaf.getCertificateChain()).willReturn(new IX509Certificate[] {leaf, intermediate});
        given(engine.getCertificate()).willReturn(leaf);

        // When
        TlsInventory inventory = TlsInventory.from("example.com:443", engine);

        // Then
        assertThat(inventory.certificateChain().get(0).keySize(), is(equalTo(0)));
        assertThat(inventory.certificateChain().get(1).keySize(), is(equalTo(2048)));
    }

    @Test
    void shouldUseLeafCertificateIfNoChain() throws Exception {
        // Given
        IX509Certificate leaf = certificate("CN=leaf", "RSA", 2048, null, false);
        given(leaf.getCertificateChain()).willReturn(new IX509Certificate[0]);
        given(engine.getCertificate()).willReturn(leaf);

        // When
        TlsInventory inventory = TlsInventory.from("example.com:443", engine);

        // Then
        assertThat(inventory.certificateChain().size(), is(equalTo(1)));
        assertThat(inventory.certificateChain().get(0).subjectDn(), is(equalTo("CN=leaf")));
    }

    @Test
    void shouldCreateEmptyIfEngineFails() throws Exception {
        // Given
        given(engine.getCipherSuites()).willThrow(new DeepVioletException("cipher suites"));
        given(engine.getCertificate()).willThrow(new DeepVioletException("certificate"));
        given(engine.getTlsMetadata()).willThrow(new DeepVioletException("metadata"));
        given(engine.getPqKeyExchangeGroups()).willThrow(new DeepVioletException("pq"));

        // When
        TlsInventory inventory = TlsInventory.from("example.com:443", engine);

        // Then
        assertThat(inventory.negotiatedProtocol(), is(nullValue()));
        assertThat(inventory.cipherSuites(), is(empty()));
        assertThat(inventory.certificateChain(), is(empty()));
        assertThat(inventory.keyExchange(), is(nullValue()));
        assertThat(inventory.pqKeyExchange(), is(nullValue()));
        assertThat(inventory.protocols(), is(empty()));
        assertThat(inventory.certificate(), is(nullValue()));
    }

    @Test
    void shouldGetSortedDistinctProtocolsIncludingNegotiated() {
        // Given
        TlsInventory inventory =
                new TlsInventory(
                        "example.com:443",
                        "TLSv1.3",
                        null,
                        List.of(
                                cipher("A", "TLSv1.2"),
                                cipher("B", "TLSv1.1"),
                                cipher("C", "TLSv1.2")),
                        List.of(),
                        null,
                        null);

        // When
        List<String> protocols = inventory.protocols();

        // Then
        assertThat(protocols, contains("TLSv1.1", "TLSv1.2", "TLSv1.3"));
    }

    @Test
    void shouldGetDistinctCipherSuiteNamesIncludingNegotiated() {
        // Given
        TlsInventory inventory =
                new TlsInventory(
                        "example.com:443",
                        null,
                        "C",
                        List.of(
                                cipher("A", "TLSv1.2"),
                                cipher("B", "TLSv1.1"),
                                cipher("A", "TLSv1.3")),
                        List.of(),
                        null,
                        null);

        // When
        List<String> names = inventory.cipherSuiteNames();

        // Then
        assertThat(names, contains("C", "A", "B"));
    }

    @Test
    void shouldGetHostAndPort() throws Exception {
        assertThat(
                TlsInventory.toHostAndPort(URI.create("https://example.com/path").toURL()),
                is(equalTo("example.com:443")));
        assertThat(
                TlsInventory.toHostAndPort(URI.create("https://example.com:8443/").toURL()),
                is(equalTo("example.com:8443")));
    }

    @Test
    void shouldFormatReport() {
        // Given
        TlsInventory inventory =
                new TlsInventory(
                        "example.com:443",
                        "TLSv1.2",
                        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                        List.of(cipher("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLSv1.2")),
                        List.of(
                                cert("CN=leaf", "RSA", 2048, "SHA256withRSA", false),
                                cert("CN=ca", "RSA", 4096, "SHA256withRSA", false),
                                cert("CN=other", "EC", 256, "SHA256withECDSA", false)),
                        new KeyExchange(KeyExchange.ECDHE, 0, "secp256r1"),
                        new PqKeyExchange(List.of("X25519MLKEM768"), true, "X25519MLKEM768"));

        // When
        String report = inventory.formatReport();

        // Then
        assertThat(
                report,
                is(
                        equalTo(
                                "Host: example.com:443"
                                        + NL
                                        + "Negotiated: TLSv1.2 / TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
                                        + NL
                                        + "Protocols Detected: TLSv1.2"
                                        + NL
                                        + "Certificate Key Sizes: RSA 2048-4096, EC 256"
                                        + NL
                                        + "Key Exchange: ECDHE secp256r1"
                                        + NL
                                        + "PQC Key Exchange Groups Supported: X25519MLKEM768"
                                        + NL
                                        + "Key Exchange Group Preferred (PQC and classical offered): X25519MLKEM768"
                                        + NL
                                        + "Cipher Suites:"
                                        + NL
                                        + "  TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (MEDIUM, TLSv1.2)"
                                        + NL
                                        + "Certificate Chain (as sent by the server):"
                                        + NL
                                        + "  [0] Subject: CN=leaf, Issuer: CN=issuer, Key: RSA 2048, Signature: SHA256withRSA, Not Valid After: 2030"
                                        + NL
                                        + "  [1] Subject: CN=ca, Issuer: CN=issuer, Key: RSA 4096, Signature: SHA256withRSA, Not Valid After: 2030"
                                        + NL
                                        + "  [2] Subject: CN=other, Issuer: CN=issuer, Key: EC 256, Signature: SHA256withECDSA, Not Valid After: 2030"
                                        + NL)));
    }

    @Test
    void shouldFormatReportWithDataNotAvailable() {
        // Given
        TlsInventory inventory = inventory(List.of(), List.of(), null);

        // When
        String report = inventory.formatReport();

        // Then
        assertThat(report, containsString("Negotiated: Not available / Not available" + NL));
        assertThat(report, containsString("Protocols Detected: Not available" + NL));
        assertThat(report, containsString("Certificate Key Sizes: Not available" + NL));
        assertThat(report, containsString("Key Exchange: Not available" + NL));
        assertThat(report, containsString("PQC Key Exchange Groups Supported: Not available" + NL));
        assertThat(
                report,
                containsString(
                        "Key Exchange Group Preferred (PQC and classical offered): Not available"
                                + NL));
        assertThat(report, containsString("Cipher Suites:" + NL + "  Not available" + NL));
        assertThat(report, containsString("  Certificate chain not available." + NL));
    }

    @Test
    void shouldFormatUnknownKeySizes() {
        // Given
        TlsInventory inventory =
                inventory(
                        List.of(),
                        List.of(
                                cert("CN=leaf", "DSA", 0, "SHA256withDSA", false),
                                cert("CN=ca", "RSA", 2048, "SHA256withRSA", false)),
                        null);

        // When
        String report = inventory.formatReport();

        // Then
        assertThat(
                report, containsString("Certificate Key Sizes: DSA Not available, RSA 2048" + NL));
        assertThat(
                report,
                containsString("Subject: CN=leaf, Issuer: CN=issuer, Key: DSA Not available,"));
    }

    @Test
    void shouldFormatDheKeyExchange() {
        // Given
        TlsInventory inventory =
                inventory(List.of(), List.of(), new KeyExchange(KeyExchange.DHE, 2048, null));

        // When
        String summary = inventory.formatSummary();

        // Then
        assertThat(summary, containsString("Key Exchange: DHE 2048 bits" + NL));
    }

    @Test
    void shouldFormatPqcKeyExchange() {
        // Given
        TlsInventory inventory =
                new TlsInventory(
                        "example.com:443",
                        null,
                        null,
                        List.of(),
                        List.of(),
                        new KeyExchange(KeyExchange.PQC, 0, "X25519MLKEM768"),
                        new PqKeyExchange(List.of(), false, "X25519"));

        // When
        String summary = inventory.formatSummary();

        // Then
        assertThat(summary, containsString("Key Exchange: PQC X25519MLKEM768" + NL));
        assertThat(summary, containsString("PQC Key Exchange Groups Supported: None" + NL));
        assertThat(
                summary,
                containsString(
                        "Key Exchange Group Preferred (PQC and classical offered): X25519" + NL));
    }

    @Test
    void shouldFormatViolations() {
        assertThat(
                TlsInventory.formatViolations(List.of("A", "B")),
                is(equalTo("PQC Violations:" + NL + "  - A" + NL + "  - B" + NL)));
        assertThat(
                TlsInventory.formatViolations(List.of()),
                is(equalTo("PQC Violations:" + NL + "  None" + NL)));
    }

    private static TlsInventory inventory(
            List<ICipherSuite> cipherSuites,
            List<ChainCertificate> chain,
            KeyExchange keyExchange) {
        return new TlsInventory(
                "example.com:443", null, null, cipherSuites, chain, keyExchange, null);
    }

    private static ICipherSuite cipherSuite(String name, String strength, String protocol) {
        ICipherSuite cipher = mock();
        given(cipher.getSuiteName()).willReturn(name);
        given(cipher.getStrengthEvaluation()).willReturn(strength);
        given(cipher.getHandshakeProtocol()).willReturn(protocol);
        return cipher;
    }

    private static TlsMetadata tls13Metadata(int keyShareGroup) {
        ServerHello serverHello = mock();
        given(serverHello.getKeyShareGroup()).willReturn(keyShareGroup);
        TlsMetadata metadata = mock();
        given(metadata.isTLS13()).willReturn(true);
        given(metadata.getServerHello()).willReturn(serverHello);
        return metadata;
    }

    private static X509Certificate x509Certificate(String subject, PublicKey key) {
        X509Certificate cert = mock();
        lenient().when(cert.getSubjectX500Principal()).thenReturn(new X500Principal(subject));
        given(cert.getPublicKey()).willReturn(key);
        return cert;
    }

    private static DSAPublicKey dsaPublicKey(int size) {
        DSAParams params = mock();
        given(params.getP()).willReturn(BigInteger.ONE.shiftLeft(size - 1));
        DSAPublicKey key = mock();
        given(key.getParams()).willReturn(params);
        return key;
    }

    private static IX509Certificate certificate(
            String subject, String keyAlgorithm, int keySize, String curve, boolean selfSigned) {
        IX509Certificate cert = mock();
        given(cert.getSubjectDN()).willReturn(subject);
        given(cert.getIssuerDN()).willReturn("CN=issuer");
        given(cert.getPublicKeyAlgorithm()).willReturn(keyAlgorithm);
        // Not used for DSA, the size is obtained from the TLS metadata.
        lenient().when(cert.getPublicKeySize()).thenReturn(keySize);
        given(cert.getPublicKeyCurve()).willReturn(curve);
        given(cert.getSigningAlgorithm()).willReturn("SHA256withRSA");
        given(cert.isSelfSignedCertificate()).willReturn(selfSigned);
        given(cert.getNotValidAfter()).willReturn("2030");
        return cert;
    }
}
