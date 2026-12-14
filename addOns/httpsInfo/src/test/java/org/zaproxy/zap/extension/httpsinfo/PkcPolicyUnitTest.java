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
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.is;

import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.ChainCertificate;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.CipherSuite;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.KeyExchange;
import org.zaproxy.zap.testutils.TestUtils;

/** Unit tests for {@link PkcPolicy}. */
class PkcPolicyUnitTest extends TestUtils {

    private static final String COMPLIANT_CIPHER = "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";

    @BeforeEach
    void setUp() {
        mockMessages(new ExtensionHttpsInfo());
    }

    @Test
    void shouldHaveNoViolationsForCompliantConfiguration() {
        // Given
        TlsInventory inventory =
                inventory(
                        List.of(
                                cipher(COMPLIANT_CIPHER, "TLSv1.2"),
                                cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3")),
                        List.of(cert("CN=leaf", "RSA", 2048, "SHA256withRSA", false)),
                        new KeyExchange(KeyExchange.ECDHE, 0, "secp256r1"));

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, is(empty()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"})
    void shouldReportProtocolNotAllowed(String protocol) {
        // Given
        TlsInventory inventory =
                inventory(List.of(cipher(COMPLIANT_CIPHER, protocol)), List.of(), null);

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, contains("Protocol not allowed: " + protocol));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "TLS_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA",
                "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
                "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
                "TLS_DHE_RSA_WITH_DES_CBC_SHA",
                "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
                "TLS_DH_anon_WITH_AES_128_CBC_SHA",
                "TLS_ECDHE_ECDSA_WITH_NULL_SHA"
            })
    void shouldReportCipherSuiteNotAllowed(String name) {
        // Given
        TlsInventory inventory = inventory(List.of(cipher(name, "TLSv1.2")), List.of(), null);

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, contains("Cipher suite not allowed: " + name));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
                "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_CHACHA20_POLY1305_SHA256"
            })
    void shouldNotReportCipherSuiteAllowed(String name) {
        // Given
        TlsInventory inventory = inventory(List.of(cipher(name, "TLSv1.2")), List.of(), null);

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, is(empty()));
    }

    @Test
    void shouldReportCipherSuiteOnlyOnceIfSupportedByMultipleProtocols() {
        // Given
        String name = "TLS_RSA_WITH_AES_128_CBC_SHA";
        TlsInventory inventory =
                inventory(
                        List.of(cipher(name, "TLSv1.2"), cipher(name, "TLSv1.3")), List.of(), null);

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, contains("Cipher suite not allowed: " + name));
    }

    @Test
    void shouldReportNegotiatedCipherSuiteNotAllowedEvenIfNotEnumerated() {
        // Given
        String name = "TLS_RSA_WITH_AES_128_CBC_SHA";
        TlsInventory inventory =
                new TlsInventory("example.com:443", "TLSv1.2", name, List.of(), List.of(), null);

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, contains("Cipher suite not allowed: " + name));
    }

    @Test
    void shouldNotReportCertificateKeyOfUnknownSize() {
        // Given
        TlsInventory inventory =
                inventory(
                        List.of(),
                        List.of(cert("CN=leaf", "DSA", 0, "SHA256withDSA", false)),
                        null);

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, is(empty()));
    }

    @Test
    void shouldReportCertificateKeysTooSmall() {
        // Given
        TlsInventory inventory =
                inventory(
                        List.of(),
                        List.of(
                                cert("CN=leaf", "EC", 192, "SHA256withECDSA", false),
                                cert("CN=intermediate", "RSA", 1024, "SHA256withRSA", false),
                                cert("CN=root", "DSA", 1024, "SHA256withDSA", true)),
                        null);

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(
                violations,
                contains(
                        "Certificate key too small: CN=leaf (EC 192 bits, minimum 224 bits)",
                        "Certificate key too small: CN=intermediate (RSA 1024 bits, minimum 2048 bits)",
                        "Certificate key too small: CN=root (DSA 1024 bits, minimum 2048 bits)"));
    }

    @Test
    void shouldNotReportCertificateKeysWithMinimumSizeOrUnknownAlgorithm() {
        // Given
        TlsInventory inventory =
                inventory(
                        List.of(),
                        List.of(
                                cert("CN=leaf", "EC", 224, "SHA256withECDSA", false),
                                cert("CN=intermediate", "RSA", 2048, "SHA256withRSA", false),
                                cert("CN=other", "Ed25519", 255, "Ed25519", false)),
                        null);

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, is(empty()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"SHA1withRSA", "sha1withECDSA", "MD5withRSA", "MD2withRSA"})
    void shouldReportSignatureAlgorithmNotAllowed(String algorithm) {
        // Given
        TlsInventory inventory =
                inventory(List.of(), List.of(cert("CN=leaf", "RSA", 2048, algorithm, false)), null);

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(
                violations,
                contains(
                        "Certificate signature algorithm not allowed: CN=leaf ("
                                + algorithm
                                + ")"));
    }

    @Test
    void shouldNotReportSignatureAlgorithmOfSelfSignedCertificate() {
        // Given
        TlsInventory inventory =
                inventory(
                        List.of(),
                        List.of(cert("CN=root", "RSA", 2048, "SHA1withRSA", true)),
                        null);

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, is(empty()));
    }

    @Test
    void shouldReportDheKeyExchangeTooSmall() {
        // Given
        TlsInventory inventory =
                inventory(List.of(), List.of(), new KeyExchange(KeyExchange.DHE, 512, null));

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, contains("DHE key exchange too small: 512 bits, minimum 1024 bits"));
    }

    @Test
    void shouldNotReportDheKeyExchangeWithMinimumSize() {
        // Given
        TlsInventory inventory =
                inventory(List.of(), List.of(), new KeyExchange(KeyExchange.DHE, 1024, null));

        // When
        List<String> violations = PkcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, is(empty()));
    }

    static TlsInventory inventory(
            List<CipherSuite> cipherSuites, List<ChainCertificate> chain, KeyExchange keyExchange) {
        return new TlsInventory("example.com:443", null, null, cipherSuites, chain, keyExchange);
    }

    static CipherSuite cipher(String name, String protocol) {
        return new CipherSuite(name, "MEDIUM", protocol);
    }

    static ChainCertificate cert(
            String subject,
            String keyAlgorithm,
            int keySize,
            String signature,
            boolean selfSigned) {
        return new ChainCertificate(
                subject, "CN=issuer", keyAlgorithm, keySize, null, signature, selfSigned, "2030");
    }
}
