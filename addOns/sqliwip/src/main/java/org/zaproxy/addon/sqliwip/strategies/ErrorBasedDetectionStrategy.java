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
import java.util.Map;
import java.util.Optional;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.sqliwip.DbErrorSignatures;
import org.zaproxy.addon.sqliwip.DbErrorSignatures.Dbms;
import org.zaproxy.addon.sqliwip.DetectionStrategy;
import org.zaproxy.addon.sqliwip.ScanContext;
import org.zaproxy.zap.model.Tech;
import org.zaproxy.zap.model.TechSet;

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

    /**
     * A payload and whether it is also sent appended to the original value. A payload that is valid
     * SQL when appended to the value (for example {@code 1 OR NULL}) can only break the query as a
     * replacement for it, so the appended request would be wasted.
     */
    private record Payload(String value, boolean appended) {

        static Payload both(String value) {
            return new Payload(value, true);
        }

        static Payload replacementOnly(String value) {
            return new Payload(value, false);
        }
    }

    /** String-context payloads: wrapped in quotes. */
    private static final List<Payload> ERROR_PAYLOADS_STRING =
            List.of(
                    Payload.both("'"),
                    Payload.both("\""),
                    Payload.both("';"),
                    Payload.both("\");"),
                    Payload.both("'("));

    /**
     * Numeric-context payloads. A digits-only value is often quoted in the query all the same
     * ({@code WHERE id='1'}), so the quotes go first; the unquoted shapes follow.
     */
    private static final List<Payload> ERROR_PAYLOADS_NUMERIC =
            List.of(
                    Payload.both("'"),
                    Payload.both("\""),
                    Payload.replacementOnly(";"),
                    Payload.both(",NULL"),
                    Payload.both(" NULL"),
                    Payload.replacementOnly(" OR NULL"),
                    Payload.replacementOnly(" AND NULL"));

    /**
     * Date-context payloads. A date is quoted in some queries and left bare in others, so the quote
     * payloads and the bare {@code ;} are both sent.
     */
    private static final List<Payload> ERROR_PAYLOADS_DATE =
            List.of(
                    Payload.both("'"),
                    Payload.both("\""),
                    Payload.replacementOnly(";"),
                    Payload.both("';"),
                    Payload.both("\");"));

    /** Fallback payloads for unknown context. */
    private static final List<Payload> ERROR_PAYLOADS_FALLBACK =
            List.of(
                    Payload.both("'"),
                    Payload.both("\""),
                    Payload.both("';"),
                    Payload.both("\");"),
                    Payload.both("'("),
                    Payload.both(")"),
                    Payload.both("NULL"),
                    Payload.both("'\"'"));

    /** How much response text on each side of a matched signature is compared. */
    private static final int ERROR_WINDOW = 80;

    /**
     * Case-insensitive markers of database content in an error page, matched as whole words. Looser
     * than {@link DbErrorSignatures} on purpose: the server-error path also has to work with custom
     * error pages that mention the database without quoting any engine's message verbatim. Yet not
     * as loose as the bare words "sql" or "jdbc", which a page template can carry whatever the
     * failure was, and an {@code ORA-nnnnn} code stands for Oracle rather than the name, so a page
     * that merely names its application server (Oracle WebLogic) does not count.
     */
    private static final Pattern DB_ERROR_MENTION =
            Pattern.compile("\\b(?:sqlexception|sqlstate)\\b", Pattern.CASE_INSENSITIVE);

    /** Markers that name an engine, which count only while that engine is in scope. */
    private static final Map<Tech, Pattern> ENGINE_MENTIONS =
            Map.of(
                    Tech.MySQL, engineMention("mysql"),
                    Tech.MariaDB, engineMention("mariadb"),
                    Tech.PostgreSQL, engineMention("postgres|postgresql|pgsql"),
                    Tech.SQLite, engineMention("sqlite"),
                    Tech.Db2, engineMention("db2"),
                    Tech.Oracle, engineMention("ora-\\d{5}"));

    private static Pattern engineMention(String alternatives) {
        return Pattern.compile("\\b(?:" + alternatives + ")\\b", Pattern.CASE_INSENSITIVE);
    }

    @Override
    public String technique() {
        return TECHNIQUE;
    }

    @Override
    public boolean detect(ScanContext context) throws IOException {
        String originalValue = context.getOriginalValue() == null ? "" : context.getOriginalValue();

        // The baseline fetched once for this parameter in scan(), before any technique ran.
        HttpMessage baseline = context.getCachedBaseline();

        // Early exit: if baseline itself contains an error signature, the page is broken. This
        // check and the control check below deliberately ignore the tech scope: an error from any
        // engine means the page cannot tell an injection from its own failure.
        if (DbErrorSignatures.identify(baseline.getResponseBody().toString()).isPresent()) {
            return false;
        }

        // Early exit: if a benign control value already errors, the page errors
        // on anything, so a signature match on a payload is not evidence of injection.
        if (StrictInputValidationGuard.errorsOnBenignInput(context)) {
            return false;
        }

        for (Payload payload : selectPayloads(context)) {
            // Probe the payload on its own first (the value replaced entirely), then appended to
            // the original value, so the reported attack value matches the shape that broke the
            // page.
            if (outOfRequests(context)) {
                return false;
            }

            HttpMessage bareMsg = context.newMessage();
            context.setParam(bareMsg, payload.value());
            context.sendAndReceive(bareMsg);

            Optional<Dbms> bareDbms =
                    DbErrorSignatures.identify(
                            bareMsg.getResponseBody().toString(), context.getTechSet());
            if (bareDbms.isPresent()) {
                if (isConfirmed(context, bareDbms.get(), bareMsg, "", originalValue, payload)) {
                    return raiseOnSignature(context, bareDbms.get(), bareMsg, payload.value());
                }
                continue;
            }

            if (raiseOnServerError(context, baseline, bareMsg, payload.value())) {
                return true;
            }

            // With no original value the appended probe would repeat the bare one.
            if (!payload.appended() || originalValue.isEmpty()) {
                continue;
            }

            if (outOfRequests(context)) {
                return false;
            }

            String attackValue = originalValue + payload.value();
            HttpMessage attackMsg = context.newMessage();
            context.setParam(attackMsg, attackValue);
            context.sendAndReceive(attackMsg);

            if (raiseOnResponse(context, baseline, attackMsg, originalValue, payload)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether a database error is trustworthy enough to alert on. An engine's error message is. A
     * generic signature, or a driver package name with no message, is too weak to accept on one
     * response, so the payload is sent again with a different surrounding value: a page that shows
     * the same error text both times is dispensing a canned rejection regardless of what the query
     * did.
     *
     * @param msg the response that carried the error
     * @param surround the text sent before the payload in {@code msg}, empty for the bare payload
     * @param originalValue the original value of the parameter
     */
    private static boolean isConfirmed(
            ScanContext context,
            Dbms dbms,
            HttpMessage msg,
            String surround,
            String originalValue,
            Payload payload)
            throws IOException {
        if (!dbms.needsConfirmation(msg.getResponseBody().toString())) {
            return true;
        }
        if (outOfRequests(context)) {
            return false;
        }
        HttpMessage confirmMsg = context.newMessage();
        context.setParam(confirmMsg, differentSurround(surround, originalValue) + payload.value());
        context.sendAndReceive(confirmMsg);
        return !showSameError(dbms, msg, confirmMsg);
    }

    /** A value to put before the payload that differs from {@code surround}. */
    private static String differentSurround(String surround, String originalValue) {
        if (surround.isEmpty()) {
            return originalValue.isEmpty() ? "1" : originalValue;
        }
        return surround.equals("1") ? "2" : "1";
    }

    private static boolean outOfRequests(ScanContext context) {
        return context.isStopped() || context.getRemainingBudget() <= 0;
    }

    /**
     * Whether two responses show the same error: same status and the same text around the matched
     * signature. Only a window around the signature is compared, so volatile content elsewhere in
     * the page (a token, a timestamp) does not make a canned error look payload-dependent.
     */
    private static boolean showSameError(Dbms dbms, HttpMessage one, HttpMessage other) {
        return one.getResponseHeader().getStatusCode() == other.getResponseHeader().getStatusCode()
                && errorWindow(dbms, one).equals(errorWindow(dbms, other));
    }

    private static String errorWindow(Dbms dbms, HttpMessage msg) {
        String body = msg.getResponseBody().toString();
        Optional<MatchResult> match = dbms.findMatch(body);
        if (match.isEmpty()) {
            return body;
        }
        return body.substring(
                Math.max(0, match.get().start() - ERROR_WINDOW),
                Math.min(body.length(), match.get().end() + ERROR_WINDOW));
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
     * Raises an alert if the response to the appended payload carries a confirmed database error
     * signature or is a database-related server error.
     *
     * @return true if an alert was raised
     */
    private boolean raiseOnResponse(
            ScanContext context,
            HttpMessage baseline,
            HttpMessage attackMsg,
            String originalValue,
            Payload payload)
            throws IOException {
        Optional<Dbms> dbms =
                DbErrorSignatures.identify(
                        attackMsg.getResponseBody().toString(), context.getTechSet());
        String attackValue = originalValue + payload.value();
        if (dbms.isPresent()) {
            return isConfirmed(
                            context, dbms.get(), attackMsg, originalValue, originalValue, payload)
                    && raiseOnSignature(context, dbms.get(), attackMsg, attackValue);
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
                && mentionsDbErrorText(context, attackMsg)) {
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

    /**
     * Whether the response body mentions the database: a driver-level marker, or the name of an
     * engine that is in scope.
     */
    private static boolean mentionsDbErrorText(ScanContext context, HttpMessage msg) {
        String body = msg.getResponseBody().toString();
        TechSet scope = context.getTechSet();
        return DB_ERROR_MENTION.matcher(body).find()
                || ENGINE_MENTIONS.entrySet().stream()
                        .anyMatch(
                                entry ->
                                        (scope == null || scope.includes(entry.getKey()))
                                                && entry.getValue().matcher(body).find());
    }

    private List<Payload> selectPayloads(ScanContext context) {
        var paramCtx = context.getParameterContext();
        if (paramCtx == null) {
            return ERROR_PAYLOADS_FALLBACK;
        }
        return switch (paramCtx.valueShape()) {
            case NUMERIC -> ERROR_PAYLOADS_NUMERIC;
            case DATE -> ERROR_PAYLOADS_DATE;
            case TEXT -> ERROR_PAYLOADS_STRING;
        };
    }
}
