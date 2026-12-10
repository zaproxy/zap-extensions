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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.ChainCertificate;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.CipherSuite;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.KeyExchange;

/**
 * The Public Key Cryptography (PKC) requirements a {@link TlsInventory} is checked against.
 *
 * <p>The {@link #DEFAULT} policy is based on the Java 21 {@code jdk.tls.disabledAlgorithms} and
 * {@code jdk.certpath.disabledAlgorithms} values, with stricter RSA and DSA key sizes. Those
 * security properties are deliberately not read at runtime, as they are often changed to allow
 * connecting to (and reporting on) servers with legacy configurations.
 *
 * @param allowedProtocols the protocols that may be supported, any others are violations.
 * @param deniedCipherSuites the patterns of the (IANA) names of the cipher suites not allowed.
 * @param minKeySizes the minimum certificate key size, by key algorithm.
 * @param deniedSignatureAlgorithms the patterns of the certificate signature algorithms not
 *     allowed, self-signed certificates are not checked.
 * @param minDhKeySize the minimum size of the negotiated DHE key exchange.
 */
record PkcPolicy(
        Set<String> allowedProtocols,
        List<Pattern> deniedCipherSuites,
        Map<String, Integer> minKeySizes,
        List<Pattern> deniedSignatureAlgorithms,
        int minDhKeySize) {

    private static final String MESSAGE_PREFIX = "httpsinfo.pkc.violation.";

    static final PkcPolicy DEFAULT =
            new PkcPolicy(
                    Set.of("TLSv1.2", "TLSv1.3"),
                    patterns(
                            "TLS_RSA_.*",
                            "TLS_ECDH_.*",
                            ".*_RC4_.*",
                            ".*_DES(40)?_.*",
                            ".*_3DES_EDE_CBC_.*",
                            ".*_anon_.*",
                            ".*_NULL_.*"),
                    Map.of("RSA", 2048, "RSASSA-PSS", 2048, "DSA", 2048, "EC", 224),
                    patterns("(MD2|MD5|SHA1)with.*"),
                    1024);

    private static List<Pattern> patterns(String... regexes) {
        return Arrays.stream(regexes)
                .map(regex -> Pattern.compile(regex, Pattern.CASE_INSENSITIVE))
                .toList();
    }

    /**
     * Checks the given inventory against this policy.
     *
     * @param inventory the TLS inventory to check.
     * @return the (localised) descriptions of the violations, empty if none.
     */
    List<String> check(TlsInventory inventory) {
        List<String> violations = new ArrayList<>();
        inventory.protocols().stream()
                .filter(protocol -> !allowedProtocols.contains(protocol))
                .forEach(protocol -> violations.add(getMessage("protocol", protocol)));
        inventory.cipherSuites().stream()
                .map(CipherSuite::name)
                .distinct()
                .filter(name -> matchesAny(deniedCipherSuites, name))
                .forEach(name -> violations.add(getMessage("cipher", name)));
        for (ChainCertificate cert : inventory.certificateChain()) {
            Integer minKeySize = minKeySizes.get(cert.keyAlgorithm());
            if (minKeySize != null && cert.keySize() < minKeySize) {
                violations.add(
                        getMessage(
                                "keysize",
                                cert.subjectDn(),
                                cert.keyAlgorithm(),
                                String.valueOf(cert.keySize()),
                                String.valueOf(minKeySize)));
            }
            if (!cert.selfSigned()
                    && cert.signatureAlgorithm() != null
                    && matchesAny(deniedSignatureAlgorithms, cert.signatureAlgorithm())) {
                violations.add(
                        getMessage("signature", cert.subjectDn(), cert.signatureAlgorithm()));
            }
        }
        KeyExchange keyExchange = inventory.keyExchange();
        if (keyExchange != null
                && KeyExchange.DHE.equals(keyExchange.type())
                && keyExchange.dhKeySize() > 0
                && keyExchange.dhKeySize() < minDhKeySize) {
            violations.add(
                    getMessage(
                            "dh",
                            String.valueOf(keyExchange.dhKeySize()),
                            String.valueOf(minDhKeySize)));
        }
        return violations;
    }

    private static boolean matchesAny(List<Pattern> patterns, String value) {
        return patterns.stream().anyMatch(pattern -> pattern.matcher(value).matches());
    }

    private static String getMessage(String key, Object... params) {
        return Constant.messages.getString(MESSAGE_PREFIX + key, params);
    }
}
