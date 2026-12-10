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

import static java.util.stream.Collectors.groupingBy;
import static java.util.stream.Collectors.joining;
import static java.util.stream.Collectors.summarizingInt;

import com.mps.deepviolet.api.DeepVioletException;
import com.mps.deepviolet.api.ICipherSuite;
import com.mps.deepviolet.api.IEngine;
import com.mps.deepviolet.api.ISession;
import com.mps.deepviolet.api.ISession.SESSION_PROPERTIES;
import com.mps.deepviolet.api.IX509Certificate;
import com.mps.deepviolet.api.tls.ServerKeyExchange;
import com.mps.deepviolet.api.tls.TlsMetadata;
import java.net.URL;
import java.util.Arrays;
import java.util.IntSummaryStatistics;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;

/**
 * The TLS configuration of a server, as reported by DeepViolet.
 *
 * <p>Note that DeepViolet only enumerates the cipher suites of the highest protocol supported by
 * the server, so lower protocols also supported are not reported.
 *
 * @param hostAndPort the host and port of the server.
 * @param negotiatedProtocol the negotiated protocol, might be {@code null}.
 * @param negotiatedCipherSuite the negotiated cipher suite, might be {@code null}.
 * @param cipherSuites the supported cipher suites.
 * @param certificateChain the certificate chain, in the order sent by the server.
 * @param keyExchange the negotiated key exchange, might be {@code null}.
 */
record TlsInventory(
        String hostAndPort,
        String negotiatedProtocol,
        String negotiatedCipherSuite,
        List<CipherSuite> cipherSuites,
        List<ChainCertificate> certificateChain,
        KeyExchange keyExchange) {

    private static final Logger LOGGER = LogManager.getLogger(TlsInventory.class);
    private static final String MESSAGE_PREFIX = "httpsinfo.pkc.";
    private static final String NEWLINE = System.lineSeparator();
    private static final String INDENT = "  ";
    private static final Pattern CIPHER_SUITE_ID = Pattern.compile("\\s*\\(0x[0-9a-fA-F]+\\)$");

    record CipherSuite(String name, String strength, String protocol) {}

    record ChainCertificate(
            String subjectDn,
            String issuerDn,
            String keyAlgorithm,
            int keySize,
            String keyCurve,
            String signatureAlgorithm,
            boolean selfSigned,
            String notValidAfter) {

        String formatKey() {
            String key = keyAlgorithm + " " + keySize;
            return keyCurve == null || keyCurve.isEmpty() ? key : key + " (" + keyCurve + ")";
        }
    }

    record KeyExchange(String type, int dhKeySize, String ecCurve) {
        static final String DHE = ServerKeyExchange.KexType.DHE.name();
        static final String ECDHE = ServerKeyExchange.KexType.ECDHE.name();
    }

    /**
     * Creates the inventory from the data gathered by the given engine. Data that cannot be
     * obtained is left empty (or {@code null}).
     *
     * @param hostAndPort the host and port of the server.
     * @param engine the DeepViolet engine for the server.
     * @return the inventory, never {@code null}.
     */
    static TlsInventory from(String hostAndPort, IEngine engine) {
        return new TlsInventory(
                hostAndPort,
                getSessionProperty(engine, SESSION_PROPERTIES.NEGOTIATED_PROTOCOL),
                stripCipherSuiteId(getSessionProperty(engine, SESSION_PROPERTIES.NEGOTIATED_CIPHER_SUITE)),
                getCipherSuites(engine),
                getCertificateChain(engine),
                getKeyExchange(engine));
    }

    static String toHostAndPort(URL url) {
        int port = url.getPort() == -1 ? url.getDefaultPort() : url.getPort();
        return url.getHost() + ":" + port;
    }

    private static String getSessionProperty(IEngine engine, SESSION_PROPERTIES property) {
        ISession session = engine.getSession();
        return session != null ? session.getSessionPropertyValue(property) : null;
    }

    private static String stripCipherSuiteId(String name) {
        return name != null ? CIPHER_SUITE_ID.matcher(name).replaceFirst("") : null;
    }

    private static List<CipherSuite> getCipherSuites(IEngine engine) {
        try {
            ICipherSuite[] ciphers = engine.getCipherSuites();
            if (ciphers == null) {
                return List.of();
            }
            return Arrays.stream(ciphers)
                    .map(
                            cipher ->
                                    new CipherSuite(
                                            stripCipherSuiteId(cipher.getSuiteName()),
                                            cipher.getStrengthEvaluation(),
                                            cipher.getHandshakeProtocol()))
                    .distinct()
                    .toList();
        } catch (DeepVioletException e) {
            LOGGER.debug("Failed to get the cipher suites: {}", e.getMessage());
            return List.of();
        }
    }

    private static List<ChainCertificate> getCertificateChain(IEngine engine) {
        try {
            IX509Certificate cert = engine.getCertificate();
            if (cert == null) {
                return List.of();
            }
            IX509Certificate[] chain = cert.getCertificateChain();
            if (chain == null || chain.length == 0) {
                chain = new IX509Certificate[] {cert};
            }
            return Arrays.stream(chain).map(TlsInventory::toChainCertificate).toList();
        } catch (DeepVioletException e) {
            LOGGER.debug("Failed to get the certificate chain: {}", e.getMessage());
            return List.of();
        }
    }

    private static ChainCertificate toChainCertificate(IX509Certificate cert) {
        return new ChainCertificate(
                cert.getSubjectDN(),
                cert.getIssuerDN(),
                Objects.requireNonNullElse(cert.getPublicKeyAlgorithm(), "UNKNOWN"),
                cert.getPublicKeySize(),
                cert.getPublicKeyCurve(),
                cert.getSigningAlgorithm(),
                cert.isSelfSignedCertificate(),
                cert.getNotValidAfter());
    }

    private static KeyExchange getKeyExchange(IEngine engine) {
        try {
            TlsMetadata metadata = engine.getTlsMetadata();
            ServerKeyExchange keyExchange =
                    metadata != null ? metadata.getServerKeyExchange() : null;
            if (keyExchange == null) {
                return null;
            }
            return new KeyExchange(
                    String.valueOf(keyExchange.getKexType()),
                    keyExchange.getDhPrimeSizeBits(),
                    keyExchange.getEcCurveName());
        } catch (DeepVioletException e) {
            LOGGER.debug("Failed to get the key exchange: {}", e.getMessage());
            return null;
        }
    }

    /**
     * Gets the protocols detected, sorted.
     *
     * @return the protocols of the negotiated connection and of the cipher suites.
     */
    List<String> protocols() {
        return Stream.concat(
                        Stream.ofNullable(negotiatedProtocol),
                        cipherSuites.stream().map(CipherSuite::protocol))
                .filter(Objects::nonNull)
                .distinct()
                .sorted()
                .toList();
    }

    String formatReport() {
        return formatSummary() + formatCipherSuites() + formatChain();
    }

    String formatSummary() {
        List<String> protocols = protocols();
        return getLine("host", hostAndPort)
                + getLine(
                        "negotiated",
                        orNotAvailable(negotiatedProtocol),
                        orNotAvailable(negotiatedCipherSuite))
                + getLine(
                        "protocols",
                        protocols.isEmpty() ? getNotAvailable() : String.join(", ", protocols))
                + getLine("keysizes", formatKeySizes())
                + getLine("keyexchange", formatKeyExchange());
    }

    String formatCipherSuites() {
        StringBuilder sb = new StringBuilder(getLine("ciphersuites"));
        if (cipherSuites.isEmpty()) {
            sb.append(INDENT).append(getNotAvailable()).append(NEWLINE);
        }
        cipherSuites.forEach(
                cipher ->
                        sb.append(INDENT)
                                .append(cipher.name())
                                .append(" (")
                                .append(cipher.strength())
                                .append(", ")
                                .append(cipher.protocol())
                                .append(')')
                                .append(NEWLINE));
        return sb.toString();
    }

    String formatChain() {
        StringBuilder sb = new StringBuilder(getLine("chain"));
        if (certificateChain.isEmpty()) {
            sb.append(INDENT).append(getLine("chain.notavailable"));
        }
        for (int i = 0; i < certificateChain.size(); i++) {
            ChainCertificate cert = certificateChain.get(i);
            sb.append(INDENT)
                    .append(
                            getLine(
                                    "chain.cert",
                                    String.valueOf(i),
                                    cert.subjectDn(),
                                    cert.issuerDn(),
                                    cert.formatKey(),
                                    cert.signatureAlgorithm(),
                                    cert.notValidAfter()));
        }
        return sb.toString();
    }

    /**
     * Formats the given violations as a block, for inclusion after the report.
     *
     * @param violations the violations, from {@link PkcPolicy#check(TlsInventory)}.
     * @return the formatted violations.
     */
    static String formatViolations(List<String> violations) {
        StringBuilder sb = new StringBuilder(getLine("violations"));
        if (violations.isEmpty()) {
            sb.append(INDENT).append(getLine("violations.none"));
        }
        violations.forEach(
                violation -> sb.append(INDENT).append("- ").append(violation).append(NEWLINE));
        return sb.toString();
    }

    private String formatKeySizes() {
        if (certificateChain.isEmpty()) {
            return getNotAvailable();
        }
        Map<String, IntSummaryStatistics> sizes =
                certificateChain.stream()
                        .collect(
                                groupingBy(
                                        ChainCertificate::keyAlgorithm,
                                        LinkedHashMap::new,
                                        summarizingInt(ChainCertificate::keySize)));
        return sizes.entrySet().stream()
                .map(
                        entry -> {
                            IntSummaryStatistics stats = entry.getValue();
                            return entry.getKey()
                                    + " "
                                    + (stats.getMin() == stats.getMax()
                                            ? String.valueOf(stats.getMin())
                                            : stats.getMin() + "-" + stats.getMax());
                        })
                .collect(joining(", "));
    }

    private String formatKeyExchange() {
        if (keyExchange == null) {
            return getNotAvailable();
        }
        if (KeyExchange.DHE.equals(keyExchange.type())) {
            return getMessage("keyexchange.dhe", String.valueOf(keyExchange.dhKeySize()));
        }
        if (KeyExchange.ECDHE.equals(keyExchange.type())) {
            return getMessage("keyexchange.ecdhe", orNotAvailable(keyExchange.ecCurve()));
        }
        return getNotAvailable();
    }

    private static String orNotAvailable(String value) {
        return value == null || value.isEmpty() ? getNotAvailable() : value;
    }

    private static String getNotAvailable() {
        return getMessage("notavailable");
    }

    private static String getLine(String key, Object... params) {
        return getMessage(key, params) + NEWLINE;
    }

    private static String getMessage(String key, Object... params) {
        return Constant.messages.getString(MESSAGE_PREFIX + key, params);
    }
}
