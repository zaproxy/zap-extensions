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

import static java.util.stream.Collectors.filtering;
import static java.util.stream.Collectors.groupingBy;
import static java.util.stream.Collectors.joining;
import static java.util.stream.Collectors.summarizingInt;

import com.mps.deepviolet.api.DeepVioletException;
import com.mps.deepviolet.api.ICipherSuite;
import com.mps.deepviolet.api.IEngine;
import com.mps.deepviolet.api.ISession;
import com.mps.deepviolet.api.ISession.SESSION_PROPERTIES;
import com.mps.deepviolet.api.IX509Certificate;
import com.mps.deepviolet.api.tls.NamedGroup;
import com.mps.deepviolet.api.tls.ServerHello;
import com.mps.deepviolet.api.tls.ServerKeyExchange;
import com.mps.deepviolet.api.tls.TlsMetadata;
import com.mps.deepviolet.persist.ImmutableCipherSuite;
import java.net.URL;
import java.security.cert.X509Certificate;
import java.security.interfaces.DSAPublicKey;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IntSummaryStatistics;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.Constant;

/**
 * The TLS configuration of a server, as reported by DeepViolet.
 *
 * @param hostAndPort the host and port of the server.
 * @param negotiatedProtocol the negotiated protocol, might be {@code null}.
 * @param negotiatedCipherSuite the negotiated cipher suite, might be {@code null}.
 * @param cipherSuites the supported cipher suites, distinct and with the names without the ID.
 * @param certificateChain the certificate chain, in the order sent by the server.
 * @param keyExchange the negotiated key exchange (the named group for TLS 1.3), might be {@code
 *     null}. DeepViolet does not offer PQC groups when negotiating, see {@code pqKeyExchange}.
 * @param pqKeyExchange the PQC key exchange support, as probed by DeepViolet, might be {@code
 *     null}.
 * @param certificate the server certificate, as obtained from the engine, to not fetch it again
 *     (each fetch connects to the server), might be {@code null}.
 */
record TlsInventory(
        String hostAndPort,
        String negotiatedProtocol,
        String negotiatedCipherSuite,
        List<ICipherSuite> cipherSuites,
        List<ChainCertificate> certificateChain,
        KeyExchange keyExchange,
        PqKeyExchange pqKeyExchange,
        IX509Certificate certificate) {

    /** Creates an inventory without the server certificate, as used by the example alerts. */
    TlsInventory(
            String hostAndPort,
            String negotiatedProtocol,
            String negotiatedCipherSuite,
            List<ICipherSuite> cipherSuites,
            List<ChainCertificate> certificateChain,
            KeyExchange keyExchange,
            PqKeyExchange pqKeyExchange) {
        this(
                hostAndPort,
                negotiatedProtocol,
                negotiatedCipherSuite,
                cipherSuites,
                certificateChain,
                keyExchange,
                pqKeyExchange,
                null);
    }

    private static final Logger LOGGER = LogManager.getLogger(TlsInventory.class);
    private static final String MESSAGE_PREFIX = "httpsinfo.pqc.";
    private static final String NEWLINE = System.lineSeparator();
    private static final String INDENT = "  ";
    private static final Pattern CIPHER_SUITE_ID = Pattern.compile("\\s*\\(0x[0-9a-fA-F]+\\)$");
    private static final String DSA = "DSA";

    /** The TLS 1.3 named groups that use (classical) ECDHE. */
    private static final Map<Integer, String> TLS13_EC_GROUPS =
            Map.of(
                    0x0017, "secp256r1",
                    0x0018, "secp384r1",
                    0x0019, "secp521r1",
                    0x001d, "x25519",
                    0x001e, "x448");

    /** The TLS 1.3 finite field DHE named groups, with their sizes. */
    private static final Map<Integer, Integer> TLS13_FFDHE_GROUPS =
            Map.of(0x0100, 2048, 0x0101, 3072, 0x0102, 4096, 0x0103, 6144, 0x0104, 8192);

    /**
     * A certificate of the chain.
     *
     * @param keySize the size of the key, {@code 0} if not known.
     */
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
            String key =
                    keyAlgorithm
                            + " "
                            + (keySize > 0 ? String.valueOf(keySize) : getNotAvailable());
            return keyCurve == null || keyCurve.isEmpty() ? key : key + " (" + keyCurve + ")";
        }
    }

    /**
     * A key exchange.
     *
     * @param group the curve (ECDHE) or the named group (PQC), might be {@code null}.
     */
    record KeyExchange(String type, int dhKeySize, String group) {
        static final String DHE = ServerKeyExchange.KexType.DHE.name();
        static final String ECDHE = ServerKeyExchange.KexType.ECDHE.name();
        static final String PQC = "PQC";
    }

    /**
     * The PQC key exchange support of the server.
     *
     * @param groups the PQC (hybrid or pure ML-KEM) groups supported, {@code null} if not known
     *     (e.g. server without TLS 1.3).
     * @param preferred whether or not the server prefers a PQC group when offered both PQC and
     *     classical groups, {@code null} if not known.
     * @param preferredGroup the group the server prefers, {@code null} if not known.
     */
    record PqKeyExchange(List<String> groups, Boolean preferred, String preferredGroup) {}

    /**
     * Creates the inventory from the data gathered by the given engine. Data that cannot be
     * obtained is left empty (or {@code null}).
     *
     * @param hostAndPort the host and port of the server.
     * @param engine the DeepViolet engine for the server.
     * @return the inventory, never {@code null}.
     */
    static TlsInventory from(String hostAndPort, IEngine engine) {
        TlsMetadata metadata = getTlsMetadata(engine);
        IX509Certificate certificate = getCertificate(engine);
        return new TlsInventory(
                hostAndPort,
                getSessionProperty(engine, SESSION_PROPERTIES.NEGOTIATED_PROTOCOL),
                stripCipherSuiteId(
                        getSessionProperty(engine, SESSION_PROPERTIES.NEGOTIATED_CIPHER_SUITE)),
                getCipherSuites(engine),
                getCertificateChain(certificate, metadata),
                getKeyExchange(metadata),
                getPqKeyExchange(engine),
                certificate);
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

    /**
     * Gets the cipher suites, distinct by value as the DeepViolet (6.1.2) implementations do not
     * implement {@code equals}.
     */
    private static List<ICipherSuite> getCipherSuites(IEngine engine) {
        try {
            ICipherSuite[] ciphers = engine.getCipherSuites();
            if (ciphers == null) {
                return List.of();
            }
            Set<List<String>> seen = new HashSet<>();
            return Arrays.stream(ciphers)
                    .<ICipherSuite>map(
                            cipher ->
                                    new ImmutableCipherSuite(
                                            stripCipherSuiteId(cipher.getSuiteName()),
                                            cipher.getStrengthEvaluation(),
                                            cipher.getHandshakeProtocol()))
                    .filter(
                            cipher ->
                                    seen.add(
                                            Arrays.asList(
                                                    cipher.getSuiteName(),
                                                    cipher.getStrengthEvaluation(),
                                                    cipher.getHandshakeProtocol())))
                    .toList();
        } catch (DeepVioletException e) {
            LOGGER.debug("Failed to get the cipher suites: {}", e.getMessage());
            return List.of();
        }
    }

    private static TlsMetadata getTlsMetadata(IEngine engine) {
        try {
            return engine.getTlsMetadata();
        } catch (DeepVioletException e) {
            LOGGER.debug("Failed to get the TLS metadata: {}", e.getMessage());
            return null;
        }
    }

    /**
     * Gets the PQC key exchange support. The results are cached by the engine, which also uses them
     * for the risk scoring.
     */
    private static PqKeyExchange getPqKeyExchange(IEngine engine) {
        try {
            return new PqKeyExchange(
                    engine.getPqKeyExchangeGroups(),
                    engine.getPqKeyExchangePreferred(),
                    engine.getPqPreferredGroup());
        } catch (DeepVioletException e) {
            LOGGER.debug("Failed to get the PQC key exchange support: {}", e.getMessage());
            return null;
        }
    }

    private static IX509Certificate getCertificate(IEngine engine) {
        try {
            return engine.getCertificate();
        } catch (DeepVioletException e) {
            LOGGER.debug("Failed to get the certificate: {}", e.getMessage());
            return null;
        }
    }

    private static List<ChainCertificate> getCertificateChain(
            IX509Certificate cert, TlsMetadata metadata) {
        if (cert == null) {
            return List.of();
        }
        try {
            IX509Certificate[] chain = cert.getCertificateChain();
            if (chain == null || chain.length == 0) {
                chain = new IX509Certificate[] {cert};
            }
            Map<String, Integer> dsaKeySizes = getDsaKeySizes(metadata);
            return Arrays.stream(chain)
                    .map(chainCert -> toChainCertificate(chainCert, dsaKeySizes))
                    .toList();
        } catch (DeepVioletException e) {
            LOGGER.debug("Failed to get the certificate chain: {}", e.getMessage());
            return List.of();
        }
    }

    /**
     * Gets the sizes of the DSA keys, by subject, from the certificates in the TLS metadata.
     * DeepViolet (6.1.1) reports the size of the encoded key for DSA, not the size of the key.
     */
    private static Map<String, Integer> getDsaKeySizes(TlsMetadata metadata) {
        if (metadata == null || metadata.getCertificateChain() == null) {
            return Map.of();
        }
        Map<String, Integer> sizes = new HashMap<>();
        for (X509Certificate cert : metadata.getCertificateChain()) {
            if (cert.getPublicKey() instanceof DSAPublicKey key && key.getParams() != null) {
                sizes.putIfAbsent(
                        cert.getSubjectX500Principal().toString(),
                        key.getParams().getP().bitLength());
            }
        }
        return sizes;
    }

    private static ChainCertificate toChainCertificate(
            IX509Certificate cert, Map<String, Integer> dsaKeySizes) {
        String keyAlgorithm = Objects.requireNonNullElse(cert.getPublicKeyAlgorithm(), "UNKNOWN");
        return new ChainCertificate(
                cert.getSubjectDN(),
                cert.getIssuerDN(),
                keyAlgorithm,
                DSA.equals(keyAlgorithm)
                        ? dsaKeySizes.getOrDefault(cert.getSubjectDN(), 0)
                        : cert.getPublicKeySize(),
                cert.getPublicKeyCurve(),
                cert.getSigningAlgorithm(),
                cert.isSelfSignedCertificate(),
                cert.getNotValidAfter());
    }

    private static KeyExchange getKeyExchange(TlsMetadata metadata) {
        if (metadata == null) {
            return null;
        }
        if (metadata.isTLS13()) {
            ServerHello serverHello = metadata.getServerHello();
            return serverHello != null ? getTls13KeyExchange(serverHello.getKeyShareGroup()) : null;
        }
        ServerKeyExchange keyExchange = metadata.getServerKeyExchange();
        if (keyExchange == null) {
            return null;
        }
        return new KeyExchange(
                Objects.toString(keyExchange.getKexType(), null),
                keyExchange.getDhPrimeSizeBits(),
                keyExchange.getEcCurveName());
    }

    private static KeyExchange getTls13KeyExchange(int group) {
        if (NamedGroup.isPostQuantum(group)) {
            return new KeyExchange(KeyExchange.PQC, 0, NamedGroup.getName(group));
        }
        String ecGroup = TLS13_EC_GROUPS.get(group);
        if (ecGroup != null) {
            return new KeyExchange(KeyExchange.ECDHE, 0, ecGroup);
        }
        Integer dhKeySize = TLS13_FFDHE_GROUPS.get(group);
        if (dhKeySize != null) {
            return new KeyExchange(KeyExchange.DHE, dhKeySize, null);
        }
        LOGGER.debug("Unknown TLS 1.3 key share group: {}", group);
        return null;
    }

    /**
     * Gets the protocols detected, sorted.
     *
     * @return the protocols of the negotiated connection and of the cipher suites.
     */
    List<String> protocols() {
        return withNegotiated(negotiatedProtocol, ICipherSuite::getHandshakeProtocol)
                .sorted()
                .toList();
    }

    /**
     * Gets the names of the cipher suites detected.
     *
     * @return the names of the negotiated cipher suite and of the cipher suites, distinct.
     */
    List<String> cipherSuiteNames() {
        return withNegotiated(negotiatedCipherSuite, ICipherSuite::getSuiteName).toList();
    }

    private Stream<String> withNegotiated(
            String negotiated, Function<ICipherSuite, String> property) {
        return Stream.concat(Stream.ofNullable(negotiated), cipherSuites.stream().map(property))
                .filter(Objects::nonNull)
                .distinct();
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
                + getLine("keyexchange", formatKeyExchange())
                + formatPqKeyExchange();
    }

    String formatCipherSuites() {
        StringBuilder sb = new StringBuilder(getLine("ciphersuites"));
        if (cipherSuites.isEmpty()) {
            sb.append(INDENT).append(getNotAvailable()).append(NEWLINE);
        }
        cipherSuites.forEach(
                cipher ->
                        sb.append(INDENT)
                                .append(cipher.getSuiteName())
                                .append(" (")
                                .append(cipher.getStrengthEvaluation())
                                .append(", ")
                                .append(cipher.getHandshakeProtocol())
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
                                    orNotAvailable(cert.signatureAlgorithm()),
                                    orNotAvailable(cert.notValidAfter())));
        }
        return sb.toString();
    }

    /**
     * Formats the given violations as a block, for inclusion after the report.
     *
     * @param violations the violations, from {@link PqcPolicy#check(TlsInventory)}.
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
                                        filtering(
                                                cert -> cert.keySize() > 0,
                                                summarizingInt(ChainCertificate::keySize))));
        return sizes.entrySet().stream()
                .map(
                        entry -> {
                            IntSummaryStatistics stats = entry.getValue();
                            String size;
                            if (stats.getCount() == 0) {
                                size = getNotAvailable();
                            } else if (stats.getMin() == stats.getMax()) {
                                size = String.valueOf(stats.getMin());
                            } else {
                                size = stats.getMin() + "-" + stats.getMax();
                            }
                            return entry.getKey() + " " + size;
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
            return getMessage("keyexchange.ecdhe", orNotAvailable(keyExchange.group()));
        }
        if (KeyExchange.PQC.equals(keyExchange.type())) {
            return getMessage("keyexchange.pqc", orNotAvailable(keyExchange.group()));
        }
        return getNotAvailable();
    }

    private String formatPqKeyExchange() {
        PqKeyExchange pq =
                Objects.requireNonNullElse(pqKeyExchange, new PqKeyExchange(null, null, null));
        String groups;
        if (pq.groups() == null) {
            groups = getNotAvailable();
        } else if (pq.groups().isEmpty()) {
            groups = getMessage("pqkeyexchange.none");
        } else {
            groups = String.join(", ", pq.groups());
        }
        return getLine("pqkeyexchange", groups)
                + getLine("pqkeyexchange.preferred", orNotAvailable(pq.preferredGroup()));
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
