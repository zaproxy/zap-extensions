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
import java.util.Set;
import java.util.regex.Pattern;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.extension.httpsinfo.TlsInventory.PqKeyExchange;

/**
 * The Post Quantum Cryptography (PQC) requirements a {@link TlsInventory} is checked against.
 *
 * <p>The {@link #DEFAULT} policy is based on:
 *
 * <ul>
 *   <li>NIST IR 8547, which classifies RSA, ECDSA, EdDSA, DSA and (EC)DH as quantum-vulnerable
 *       (deprecated after 2030, disallowed after 2035) and keeps AES (128 bits or more) as
 *       approved;
 *   <li>FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA), the PQC replacements;
 *   <li>draft-ietf-tls-ecdhe-mlkem, which defines the hybrid ML-KEM key exchange groups (e.g.
 *       {@code X25519MLKEM768}) for TLS 1.3 only.
 * </ul>
 *
 * @param pqcProtocols the protocols that support PQC key exchange, any others are violations.
 * @param deniedCipherSuites the patterns of the (IANA) names of the cipher suites not allowed,
 *     those with symmetric keys smaller than 128 bits.
 * @param quantumVulnerableKeyAlgorithms the (Java) names of the certificate key algorithms that are
 *     quantum-vulnerable, unknown algorithms are not checked.
 */
record PqcPolicy(
        Set<String> pqcProtocols,
        List<Pattern> deniedCipherSuites,
        Set<String> quantumVulnerableKeyAlgorithms) {

    private static final String MESSAGE_PREFIX = "httpsinfo.pqc.violation.";

    static final PqcPolicy DEFAULT =
            new PqcPolicy(
                    Set.of("TLSv1.3"),
                    patterns(".*_NULL_.*", ".*_EXPORT.*", ".*_DES(40)?_.*", ".*_3DES_.*"),
                    Set.of("RSA", "RSASSA-PSS", "EC", "DSA", "EdDSA", "Ed25519", "Ed448"));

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
                .filter(protocol -> !pqcProtocols.contains(protocol))
                .forEach(protocol -> violations.add(getMessage("protocol", protocol)));
        PqKeyExchange pqKeyExchange = inventory.pqKeyExchange();
        if (pqKeyExchange != null && pqKeyExchange.groups() != null) {
            if (pqKeyExchange.groups().isEmpty()) {
                violations.add(getMessage("kex.unsupported"));
            } else if (Boolean.FALSE.equals(pqKeyExchange.preferred())) {
                violations.add(
                        getMessage(
                                "kex.notpreferred",
                                pqKeyExchange.preferredGroup(),
                                String.join(", ", pqKeyExchange.groups())));
            }
        }
        inventory.cipherSuiteNames().stream()
                .filter(name -> matchesAny(deniedCipherSuites, name))
                .forEach(name -> violations.add(getMessage("cipher", name)));
        inventory.certificateChain().stream()
                .filter(cert -> quantumVulnerableKeyAlgorithms.contains(cert.keyAlgorithm()))
                .forEach(
                        cert ->
                                violations.add(
                                        getMessage("certkey", cert.subjectDn(), cert.formatKey())));
        return violations;
    }

    private static boolean matchesAny(List<Pattern> patterns, String value) {
        return patterns.stream().anyMatch(pattern -> pattern.matcher(value).matches());
    }

    private static String getMessage(String key, Object... params) {
        return Constant.messages.getString(MESSAGE_PREFIX + key, params);
    }
}
