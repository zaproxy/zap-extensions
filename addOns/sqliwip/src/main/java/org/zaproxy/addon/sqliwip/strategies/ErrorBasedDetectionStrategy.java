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
package org.zaproxy.addon.sqliwip.strategies;

import java.io.IOException;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.sqliwip.DbErrorSignatures;
import org.zaproxy.addon.sqliwip.DbErrorSignatures.Dbms;
import org.zaproxy.addon.sqliwip.DetectionStrategy;
import org.zaproxy.addon.sqliwip.ScanContext;

/**
 * Detects SQL injection by breaking the query with a metacharacter and recognizing a database error
 * signature ({@link DbErrorSignatures}) in the response.
 *
 * <p>A signature match alone is not enough to alert: see {@link StrictInputValidationGuard} for the
 * control check, and the confirmation probe for matches on the generic signature group only.
 */
public class ErrorBasedDetectionStrategy implements DetectionStrategy {

    /** The technique name, which keys this strategy's request budget. */
    public static final String TECHNIQUE = "ERROR";

    /** String-context payloads: wrapped in quotes. */
    private static final List<String> ERROR_PAYLOADS_STRING =
            List.of("'", "\"", "';", "\");", "'(");

    /**
     * Numeric-context payloads. A digits-only value is often quoted in the query all the same
     * ({@code WHERE id='1'}), so the quotes go first; the unquoted shapes follow.
     */
    private static final List<String> ERROR_PAYLOADS_NUMERIC =
            List.of("'", "\"", "+NULL", ",NULL", " NULL", " OR NULL", " AND NULL");

    /** Fallback payloads for unknown context. */
    private static final List<String> ERROR_PAYLOADS_FALLBACK =
            List.of("'", "\"", "';", "\");", "'(", ")", "NULL", "'\"");

    /**
     * Case-insensitive markers of database content in an error page, matched as whole words. Looser
     * than {@link DbErrorSignatures} on purpose: the server-error path also has to work with custom
     * error pages that mention the database without quoting any engine's message verbatim. Whole
     * words, and an {@code ORA-nnnnn} code rather than the name "Oracle", so a page that merely
     * names its application server (Oracle WebLogic) or contains "db2" inside a token does not
     * count.
     */
    private static final Pattern DB_ERROR_MENTION =
            Pattern.compile(
                    "\\b(?:sql|sqlite|mysql|mariadb|postgres|postgresql|pgsql|jdbc|odbc|db2|sqlstate"
                            + "|sqlexception|ora-\\d{5})\\b",
                    Pattern.CASE_INSENSITIVE);

    @Override
    public String technique() {
        return TECHNIQUE;
    }

    @Override
    public boolean detect(ScanContext context) throws IOException {
        String originalValue = context.getOriginalValue() == null ? "" : context.getOriginalValue();

        // The baseline fetched once for this parameter in scan(), before any technique ran.
        HttpMessage baseline = context.getCachedBaseline();

        // Early exit: if baseline itself contains an error signature, the page is broken
        if (DbErrorSignatures.identify(baseline.getResponseBody().toString()).isPresent()) {
            return false;
        }

        // Early exit: if a value with no SQL metacharacters at all already errors, the page errors
        // on anything, so a signature match on a payload is not evidence of injection.
        if (StrictInputValidationGuard.errorsOnBenignInput(context)) {
            return false;
        }

        List<String> payloads = selectPayloads(context);

        for (String payload : payloads) {
            // Probe the bare payload first (the value replaced entirely), then the payload appended
            // to the original value, so the reported attack value matches the shape that broke the
            // page.
            if (outOfRequests(context)) {
                return false;
            }

            HttpMessage bareMsg = context.newMessage();
            context.setParam(bareMsg, payload);
            context.sendAndReceive(bareMsg);

            Optional<Dbms> bareDbms =
                    DbErrorSignatures.identify(
                            bareMsg.getResponseBody().toString(), context.getTechSet());
            if (bareDbms.isPresent()) {
                if (bareDbms.get() == Dbms.GENERIC) {
                    if (outOfRequests(context)) {
                        return false;
                    }
                    if (isCannedResponse(context, bareMsg, originalValue, payload)) {
                        continue;
                    }
                }
                return raiseOnSignature(context, bareDbms.get(), bareMsg, payload);
            }

            if (raiseOnServerError(context, baseline, bareMsg, payload)) {
                return true;
            }

            // With no original value the appended probe would repeat the bare one.
            if (originalValue.isEmpty()) {
                continue;
            }

            if (outOfRequests(context)) {
                return false;
            }

            String attackValue = originalValue + payload;
            HttpMessage attackMsg = context.newMessage();
            context.setParam(attackMsg, attackValue);
            context.sendAndReceive(attackMsg);

            if (raiseOnResponse(context, baseline, attackMsg, attackValue)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a generic database error is a canned response rather than something the query
     * produced. Generic signatures are too weak to accept on one response, so the payload is sent
     * again with a different surrounding value: a page that answers both probes identically is
     * dispensing the same rejection regardless of what the query did.
     *
     * @param bareMsg the response to the payload sent on its own
     * @param originalValue the original value, or empty if there is none, in which case a stand-in
     *     value is used so the two probes still differ
     * @param payload the payload that produced {@code bareMsg}
     */
    private static boolean isCannedResponse(
            ScanContext context, HttpMessage bareMsg, String originalValue, String payload)
            throws IOException {
        HttpMessage confirmMsg = context.newMessage();
        context.setParam(confirmMsg, (originalValue.isEmpty() ? "1" : originalValue) + payload);
        context.sendAndReceive(confirmMsg);
        return isSameResponse(bareMsg, confirmMsg);
    }

    private static boolean outOfRequests(ScanContext context) {
        return context.isStopped() || context.getRemainingBudget() <= 0;
    }

    /** Whether two probe responses are indistinguishable: same status and same body. */
    private static boolean isSameResponse(HttpMessage one, HttpMessage other) {
        return one.getResponseHeader().getStatusCode() == other.getResponseHeader().getStatusCode()
                && one.getResponseBody().toString().equals(other.getResponseBody().toString());
    }

    /** Raises the medium-confidence alert for a matched database error signature. */
    private boolean raiseOnSignature(
            ScanContext context, Dbms dbms, HttpMessage attackMsg, String attackValue) {
        String evidence =
                dbms.findMatchedFragment(attackMsg.getResponseBody().toString())
                        .orElse(dbms.getLabel());
        context.newAlert()
                .setConfidence(Alert.CONFIDENCE_MEDIUM)
                .setParam(context.getParamName())
                .setAttack(attackValue)
                .setEvidence(evidence)
                .setOtherInfo(
                        Constant.messages.getString("sqliwip.otherinfo.rdbms", dbms.getLabel()))
                .setMessage(attackMsg)
                .raise();
        return true;
    }

    /**
     * Raises an alert if the response carries a database error signature or is a database-related
     * server error.
     *
     * @return true if an alert was raised
     */
    private boolean raiseOnResponse(
            ScanContext context, HttpMessage baseline, HttpMessage attackMsg, String attackValue)
            throws IOException {
        Optional<Dbms> dbms =
                DbErrorSignatures.identify(
                        attackMsg.getResponseBody().toString(), context.getTechSet());
        if (dbms.isPresent()) {
            return raiseOnSignature(context, dbms.get(), attackMsg, attackValue);
        }

        return raiseOnServerError(context, baseline, attackMsg, attackValue);
    }

    /**
     * A payload that turns a working baseline into a server error (while a safe control value does
     * not) is evidence of injection only when the error page talks about the database: input
     * validation rejects metacharacters with a bare 500 just as happily (for example a generic
     * "Invalid Input" exception), and without database content the two are indistinguishable.
     *
     * @return true if an alert was raised
     */
    private boolean raiseOnServerError(
            ScanContext context, HttpMessage baseline, HttpMessage attackMsg, String attackValue) {
        if (isServerError(attackMsg)
                && !isServerError(baseline)
                && (context.getCachedControl() == null
                        || !isServerError(context.getCachedControl()))
                && mentionsDbErrorText(attackMsg)) {
            context.newAlert()
                    .setConfidence(Alert.CONFIDENCE_LOW)
                    .setParam(context.getParamName())
                    .setAttack(attackValue)
                    .setEvidence(attackMsg.getResponseHeader().getPrimeHeader().trim())
                    .setMessage(attackMsg)
                    .raise();
            return true;
        }
        return false;
    }

    private static boolean isServerError(HttpMessage msg) {
        int status = msg.getResponseHeader().getStatusCode();
        return status >= 500 && status < 600;
    }

    /** Whether the response body mentions the database, driver content, or an engine name. */
    private static boolean mentionsDbErrorText(HttpMessage msg) {
        return DB_ERROR_MENTION.matcher(msg.getResponseBody().toString()).find();
    }

    private List<String> selectPayloads(ScanContext context) {
        var paramCtx = context.getParameterContext();
        if (paramCtx == null) {
            return ERROR_PAYLOADS_FALLBACK;
        }
        if (paramCtx.isNumericContext()) {
            return ERROR_PAYLOADS_NUMERIC;
        }
        if (paramCtx.isStringLiteralContext()) {
            return ERROR_PAYLOADS_STRING;
        }
        return ERROR_PAYLOADS_FALLBACK;
    }
}
