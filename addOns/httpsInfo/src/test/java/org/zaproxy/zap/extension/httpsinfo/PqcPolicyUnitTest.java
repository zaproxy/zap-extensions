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

import com.mps.deepviolet.api.ICipherSuite;
import com.mps.deepviolet.persist.ImmutableCipherSuite;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.ChainCertificate;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.PqKeyExchange;
import org.zaproxy.zap.testutils.TestUtils;

/** Unit tests for {@link PqcPolicy}. */
class PqcPolicyUnitTest extends TestUtils {

    private static final String TLS13_SUITE = "TLS_AES_128_GCM_SHA256";
    private static final PqKeyExchange PQ_PREFERRED =
            new PqKeyExchange(List.of("X25519MLKEM768"), true, "X25519MLKEM768");

    @BeforeEach
    void setUp() {
        mockMessages(new ExtensionHttpsInfo());
    }

    @Test
    void shouldHaveNoViolationsForPqcConfiguration() {
        // Given
        TlsInventory inventory =
                inventory(
                        List.of(
                                cipher(TLS13_SUITE, "TLSv1.3"),
                                cipher("TLS_AES_256_GCM_SHA384", "TLSv1.3")),
                        List.of(cert("CN=leaf", "ML-DSA-65", 0)),
                        PQ_PREFERRED);

        // When
        List<String> violations = PqcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, is(empty()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2"})
    void shouldReportProtocolWithoutPqcKeyExchange(String protocol) {
        // Given
        TlsInventory inventory =
                inventory(List.of(cipher(TLS13_SUITE, protocol)), List.of(), PQ_PREFERRED);

        // When
        List<String> violations = PqcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, contains("Protocol without PQC key exchange: " + protocol));
    }

    @Test
    void shouldReportNoPqcKeyExchangeSupported() {
        // Given
        TlsInventory inventory =
                inventory(List.of(), List.of(), new PqKeyExchange(List.of(), false, "X25519"));

        // When
        List<String> violations = PqcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(
                violations,
                contains("No PQC key exchange group supported (for example, X25519MLKEM768)"));
    }

    @Test
    void shouldReportClassicalKeyExchangePreferred() {
        // Given
        TlsInventory inventory =
                inventory(
                        List.of(),
                        List.of(),
                        new PqKeyExchange(
                                List.of("X25519MLKEM768", "SecP256r1MLKEM768"), false, "X25519"));

        // When
        List<String> violations = PqcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(
                violations,
                contains(
                        "Classical key exchange group preferred: X25519 (PQC groups supported: X25519MLKEM768, SecP256r1MLKEM768)"));
    }

    @Test
    void shouldNotReportPqcKeyExchangeSupportedIfPreferenceNotKnown() {
        // Given
        TlsInventory inventory =
                inventory(
                        List.of(),
                        List.of(),
                        new PqKeyExchange(List.of("X25519MLKEM768"), null, null));

        // When
        List<String> violations = PqcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, is(empty()));
    }

    @Test
    void shouldNotReportPqcKeyExchangeIfNotKnown() {
        // Given
        TlsInventory pqNotProbed = inventory(List.of(), List.of(), null);
        TlsInventory pqInconclusive =
                inventory(List.of(), List.of(), new PqKeyExchange(null, null, null));

        // When / Then
        assertThat(PqcPolicy.DEFAULT.check(pqNotProbed), is(empty()));
        assertThat(PqcPolicy.DEFAULT.check(pqInconclusive), is(empty()));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
                "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
                "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
                "TLS_DHE_RSA_WITH_DES_CBC_SHA",
                "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"
            })
    void shouldReportCipherSuiteWithSymmetricKeySmallerThan128Bits(String name) {
        // Given
        TlsInventory inventory =
                inventory(List.of(cipher(name, "TLSv1.3")), List.of(), PQ_PREFERRED);

        // When
        List<String> violations = PqcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(
                violations,
                contains("Cipher suite with a symmetric key smaller than 128 bits: " + name));
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "TLS_AES_128_GCM_SHA256",
                "TLS_AES_256_GCM_SHA384",
                "TLS_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
            })
    void shouldNotReportCipherSuiteWithSymmetricKeyOf128BitsOrMore(String name) {
        // Given
        TlsInventory inventory =
                inventory(List.of(cipher(name, "TLSv1.3")), List.of(), PQ_PREFERRED);

        // When
        List<String> violations = PqcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, is(empty()));
    }

    @Test
    void shouldReportNegotiatedCipherSuiteEvenIfNotEnumerated() {
        // Given
        String name = "TLS_RSA_WITH_3DES_EDE_CBC_SHA";
        TlsInventory inventory =
                new TlsInventory(
                        "example.com:443",
                        "TLSv1.3",
                        name,
                        List.of(),
                        List.of(),
                        null,
                        PQ_PREFERRED);

        // When
        List<String> violations = PqcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(
                violations,
                contains("Cipher suite with a symmetric key smaller than 128 bits: " + name));
    }

    @Test
    void shouldReportQuantumVulnerableCertificateKeysRegardlessOfSize() {
        // Given
        TlsInventory inventory =
                inventory(
                        List.of(),
                        List.of(
                                cert("CN=leaf", "EC", 384),
                                cert("CN=intermediate", "RSA", 4096),
                                cert("CN=other", "Ed25519", 0),
                                cert("CN=root", "DSA", 3072)),
                        PQ_PREFERRED);

        // When
        List<String> violations = PqcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(
                violations,
                contains(
                        "Quantum-vulnerable certificate key: CN=leaf (EC 384)",
                        "Quantum-vulnerable certificate key: CN=intermediate (RSA 4096)",
                        "Quantum-vulnerable certificate key: CN=other (Ed25519 Not available)",
                        "Quantum-vulnerable certificate key: CN=root (DSA 3072)"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"ML-DSA", "ML-DSA-87", "SLH-DSA-SHA2-128s", "UNKNOWN"})
    void shouldNotReportPqcOrUnknownCertificateKeys(String keyAlgorithm) {
        // Given
        TlsInventory inventory =
                inventory(List.of(), List.of(cert("CN=leaf", keyAlgorithm, 0)), PQ_PREFERRED);

        // When
        List<String> violations = PqcPolicy.DEFAULT.check(inventory);

        // Then
        assertThat(violations, is(empty()));
    }

    private static TlsInventory inventory(
            List<ICipherSuite> cipherSuites,
            List<ChainCertificate> chain,
            PqKeyExchange pqKeyExchange) {
        return new TlsInventory(
                "example.com:443", null, null, cipherSuites, chain, null, pqKeyExchange);
    }

    static ICipherSuite cipher(String name, String protocol) {
        return new ImmutableCipherSuite(name, "MEDIUM", protocol);
    }

    private static ChainCertificate cert(String subject, String keyAlgorithm, int keySize) {
        return cert(subject, keyAlgorithm, keySize, "SHA256withRSA", false);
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
