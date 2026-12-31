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
package org.zaproxy.addon.mcp;

import java.math.BigInteger;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.commonlib.CommonAlertTag;
import org.zaproxy.addon.commonlib.PolicyTag;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/**
 * A passive scan rule that checks the session ID an MCP server assigns in the {@code
 * Mcp-Session-Id} response header.
 *
 * <p>It reports IDs that are too short to hold 64 bits of entropy, whatever generated them, and IDs
 * that are time-based (version 1) UUIDs.
 */
public class McpSessionIdScanRule extends PluginPassiveScanner {

    private static final int PLUGIN_ID = 10118;

    private static final String MESSAGE_PREFIX = "mcp.pscan.sessionid.";

    private static final String SESSION_HEADER = "Mcp-Session-Id";

    /** The entropy a session ID needs to resist guessing, as per the OWASP guidance. */
    private static final int MIN_ENTROPY_BITS = 64;

    private static final Pattern UUID_PATTERN =
            Pattern.compile("\\p{XDigit}{8}(?:-\\p{XDigit}{4}){3}-\\p{XDigit}{12}");

    /** The alphabets checked, from the smallest to the largest. */
    private static final List<Alphabet> ALPHABETS =
            List.of(
                    new Alphabet("[0-9]+", 10),
                    new Alphabet("[0-9a-f]+|[0-9A-F]+", 16),
                    new Alphabet("[0-9a-z]+|[0-9A-Z]+", 36),
                    new Alphabet("[0-9a-zA-Z]+", 62),
                    new Alphabet("[0-9a-zA-Z+/=_-]+", 64));

    /** The number of visible ASCII characters, the only ones allowed in a session ID. */
    private static final int VISIBLE_ASCII_SIZE = 94;

    private static final Map<String, String> ALERT_TAGS;

    static {
        Map<String, String> alertTags =
                new HashMap<>(
                        CommonAlertTag.toMap(
                                CommonAlertTag.OWASP_2025_A07_AUTH_FAIL,
                                CommonAlertTag.OWASP_2021_A07_AUTH_FAIL,
                                CommonAlertTag.OWASP_2017_A02_BROKEN_AUTH,
                                CommonAlertTag.WSTG_V42_SESS_01_SESS_MANAGEMENT));
        alertTags.put(PolicyTag.PENTEST.getTag(), "");
        alertTags.put(PolicyTag.QA_STD.getTag(), "");
        alertTags.put(PolicyTag.API.getTag(), "");
        ALERT_TAGS = Collections.unmodifiableMap(alertTags);
    }

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        String sessionId = msg.getResponseHeader().getHeader(SESSION_HEADER);
        if (sessionId == null || sessionId.isBlank()) {
            return;
        }
        sessionId = sessionId.trim();
        if (sessionId.equals(msg.getRequestHeader().getHeader(SESSION_HEADER))) {
            // The server is echoing the ID the client sent, it was reported when assigned.
            return;
        }

        int maxEntropy = maxEntropyBits(sessionId);
        if (maxEntropy < MIN_ENTROPY_BITS) {
            buildTooShortAlert(sessionId, maxEntropy).raise();
        } else if (isTimeBasedUuid(sessionId)) {
            buildTimeBasedUuidAlert(sessionId).raise();
        }
    }

    /**
     * Returns the entropy, in bits, the given value would have if every character was chosen at
     * random from the smallest alphabet that contains all of them.
     *
     * <p>The actual entropy can only be lower than this.
     */
    static int maxEntropyBits(String value) {
        int alphabetSize =
                ALPHABETS.stream()
                        .filter(alphabet -> alphabet.pattern().matcher(value).matches())
                        .mapToInt(Alphabet::size)
                        .findFirst()
                        .orElse(VISIBLE_ASCII_SIZE);
        // The base 2 logarithm, rounded down, of the number of values with that length.
        return BigInteger.valueOf(alphabetSize).pow(value.length()).bitLength() - 1;
    }

    static boolean isTimeBasedUuid(String value) {
        return UUID_PATTERN.matcher(value).matches() && UUID.fromString(value).version() == 1;
    }

    private AlertBuilder buildTooShortAlert(String sessionId, int maxEntropy) {
        return buildAlert(sessionId, "1")
                .setName(Constant.messages.getString(MESSAGE_PREFIX + "tooshort.name"))
                .setRisk(Alert.RISK_MEDIUM)
                .setDescription(Constant.messages.getString(MESSAGE_PREFIX + "tooshort.desc"))
                .setOtherInfo(
                        Constant.messages.getString(
                                MESSAGE_PREFIX + "tooshort.otherinfo",
                                sessionId.length(),
                                maxEntropy,
                                MIN_ENTROPY_BITS))
                .setCweId(331); // CWE-331: Insufficient Entropy
    }

    private AlertBuilder buildTimeBasedUuidAlert(String sessionId) {
        return buildAlert(sessionId, "2")
                .setName(Constant.messages.getString(MESSAGE_PREFIX + "timebased.name"))
                .setRisk(Alert.RISK_LOW)
                .setDescription(Constant.messages.getString(MESSAGE_PREFIX + "timebased.desc"))
                // CWE-340: Generation of Predictable Numbers or Identifiers
                .setCweId(340);
    }

    private AlertBuilder buildAlert(String sessionId, String ref) {
        return newAlert()
                .setConfidence(Alert.CONFIDENCE_HIGH)
                .setSolution(Constant.messages.getString(MESSAGE_PREFIX + "soln"))
                .setReference(Constant.messages.getString(MESSAGE_PREFIX + "refs"))
                .setEvidence(sessionId)
                .setWascId(18) // WASC-18: Credential and Session Prediction
                .setAlertRef(PLUGIN_ID + "-" + ref);
    }

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return Constant.messages.getString(MESSAGE_PREFIX + "name");
    }

    @Override
    public Map<String, String> getAlertTags() {
        return ALERT_TAGS;
    }

    @Override
    public List<Alert> getExampleAlerts() {
        return List.of(
                buildTooShortAlert("k3j9x2m7q1", 51).build(),
                buildTimeBasedUuidAlert("d9428888-122b-11e1-b85c-61cd3cbb3210").build());
    }

    private record Alphabet(Pattern pattern, int size) {

        Alphabet(String regex, int size) {
            this(Pattern.compile(regex), size);
        }
    }
}
