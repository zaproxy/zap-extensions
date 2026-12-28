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
package org.zaproxy.addon.authhelper.report;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;
import java.util.regex.Pattern;
import org.apache.commons.httpclient.URI;
import org.apache.commons.httpclient.URIException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.addon.authhelper.internal.InitiatorHistoryType;
import org.zaproxy.addon.authhelper.internal.db.Diagnostic;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticMessage;
import org.zaproxy.addon.authhelper.internal.db.DiagnosticStep;
import org.zaproxy.zap.authentication.AuthenticationMethod;
import org.zaproxy.zap.authentication.AuthenticationMethod.AuthCheckingStrategy;
import org.zaproxy.zap.model.Context;

/**
 * The authentication state of the messages recorded by the {@code diagnostics} job with the {@code
 * session_status} type, which gives the authentication status of the report.
 *
 * <p>The messages are evaluated with the verification of the context, without side effects (the
 * core verification increments stats and can poll):
 *
 * <ul>
 *   <li>with poll verification, the poll messages;
 *   <li>otherwise, the messages in the context which are not authentication related.
 * </ul>
 *
 * The recorded messages have the final response, so a request that the core sent again after
 * authenticating again has the response of the second request.
 */
public final class SessionStatus {

    private static final Logger LOGGER = LogManager.getLogger(SessionStatus.class);

    /** The authentication state of a message. */
    public enum State {
        LOGGED_IN,
        LOGGED_OUT,
        UNKNOWN
    }

    /**
     * The number of messages in each state.
     *
     * @param loggedIn the number of messages logged in.
     * @param loggedOut the number of messages logged out.
     * @param unknown the number of messages in an unknown state.
     */
    public record Counts(long loggedIn, long loggedOut, long unknown, boolean loggedInIndicator) {

        /**
         * Constructs the counts of a verification with a logged in indicator.
         *
         * @param loggedIn the number of messages logged in.
         * @param loggedOut the number of messages logged out.
         * @param unknown the number of messages in an unknown state.
         */
        public Counts(long loggedIn, long loggedOut, long unknown) {
            this(loggedIn, loggedOut, unknown, true);
        }

        /**
         * Tells whether there are authenticated messages: the ones logged in, or, if the
         * verification has no logged in indicator (only a logged out one), the ones in an unknown
         * state, as the core assumes those are authenticated.
         *
         * @return {@code true} if there are authenticated messages, {@code false} otherwise.
         */
        public boolean hasAuthenticated() {
            return loggedIn > 0 || (!loggedInIndicator && unknown > 0);
        }

        /**
         * Tells whether the session status passed, that is, there are authenticated messages and
         * none logged out. The messages in an unknown state do not fail it.
         *
         * @return {@code true} if it passed, {@code false} otherwise.
         * @see #hasAuthenticated()
         */
        public boolean passed() {
            return hasAuthenticated() && loggedOut == 0;
        }
    }

    /** Reads the HTTP message with the given history ID. */
    @FunctionalInterface
    public interface MessageReader {

        HttpMessage read(int messageId) throws Exception;
    }

    private SessionStatus() {}

    /**
     * Evaluates the messages of the given diagnostics, read from the history.
     *
     * @param context the context, with the verification.
     * @param diagnostics the diagnostics, only the ones of the context and the given authentication
     *     method are evaluated.
     * @param authenticationMethod the authentication method of the diagnostics recorded by the job.
     * @param since when the recording started, the diagnostics created before are not evaluated,
     *     might be {@code null} to evaluate all.
     * @return the counts of the states.
     * @see #evaluate(Context, List, String, Instant, MessageReader)
     */
    public static Counts evaluate(
            Context context,
            List<Diagnostic> diagnostics,
            String authenticationMethod,
            Instant since) {
        return evaluate(
                context,
                diagnostics,
                authenticationMethod,
                since,
                id -> new HistoryReference(id).getHttpMessage());
    }

    /**
     * Evaluates the messages of the given diagnostics. Each message is evaluated once, even if it
     * is in more than one diagnostic.
     *
     * @param context the context, with the verification.
     * @param diagnostics the diagnostics, only the ones of the context and the given authentication
     *     method are evaluated.
     * @param authenticationMethod the authentication method of the diagnostics recorded by the job.
     * @param since when the recording started, the diagnostics created before are not evaluated,
     *     might be {@code null} to evaluate all.
     * @param reader the reader of the messages.
     * @return the counts of the states.
     */
    public static Counts evaluate(
            Context context,
            List<Diagnostic> diagnostics,
            String authenticationMethod,
            Instant since,
            MessageReader reader) {
        AuthenticationMethod method = context.getAuthenticationMethod();
        boolean poll = method.getAuthCheckingStrategy() == AuthCheckingStrategy.POLL_URL;
        long loggedIn = 0;
        long loggedOut = 0;
        long unknown = 0;
        Set<Integer> evaluated = new HashSet<>();
        for (Diagnostic diagnostic : diagnostics) {
            if (!context.getName().equals(diagnostic.getContext())
                    || !authenticationMethod.equals(diagnostic.getAuthenticationMethod())
                    || isBefore(diagnostic, since)) {
                continue;
            }
            for (DiagnosticStep step : diagnostic.getSteps()) {
                for (DiagnosticMessage diagMessage : step.getMessages()) {
                    if (!isEvaluated(poll, diagMessage.getInitiator())
                            || !evaluated.add(diagMessage.getMessageId())) {
                        continue;
                    }
                    HttpMessage msg = read(reader, diagMessage.getMessageId());
                    if (msg == null || !isOfContext(context, method, poll, msg)) {
                        continue;
                    }
                    switch (getState(method, msg)) {
                        case LOGGED_IN -> loggedIn++;
                        case LOGGED_OUT -> loggedOut++;
                        case UNKNOWN -> unknown++;
                    }
                }
            }
        }
        return new Counts(
                loggedIn, loggedOut, unknown, method.getLoggedInIndicatorPattern() != null);
    }

    /**
     * Tells whether the given diagnostic was created before the given time. Compared in
     * milliseconds, as the timestamp read from the database might have less precision than the time
     * the recording started.
     */
    static boolean isBefore(Diagnostic diagnostic, Instant since) {
        return since != null
                && diagnostic.getCreateTimestamp() != null
                && diagnostic
                        .getCreateTimestamp()
                        .truncatedTo(ChronoUnit.MILLIS)
                        .isBefore(since.truncatedTo(ChronoUnit.MILLIS));
    }

    /**
     * Tells whether the given message is of the context: with poll verification, a poll to the poll
     * URL of the context (which does not need to be in the context), as the polls of other contexts
     * are also recorded, none if there is no poll URL; otherwise, a message in the context.
     */
    private static boolean isOfContext(
            Context context, AuthenticationMethod method, boolean poll, HttpMessage msg) {
        URI uri = msg.getRequestHeader().getURI();
        if (!poll) {
            return context.isInContext(uri.toString());
        }
        return isSameUrl(method.getPollUrl(), uri);
    }

    /**
     * Tells whether the given URL, as the core creates the poll request from it, is the same as the
     * given URI, ignoring the case of the scheme and host and the default port.
     */
    static boolean isSameUrl(String url, URI uri) {
        if (url == null || url.isEmpty()) {
            return false;
        }
        try {
            URI other = new URI(url, true);
            return normalise(other).equals(normalise(uri));
        } catch (URIException e) {
            LOGGER.debug("Failed to parse the URL {}:", url, e);
            return false;
        }
    }

    private static List<String> normalise(URI uri) throws URIException {
        String scheme = Objects.toString(uri.getScheme(), "").toLowerCase(Locale.ROOT);
        int port = uri.getPort();
        if (port == -1) {
            port = "https".equals(scheme) ? 443 : 80;
        }
        String path = uri.getEscapedPath();
        return Arrays.asList(
                scheme,
                Objects.toString(uri.getHost(), "").toLowerCase(Locale.ROOT),
                String.valueOf(port),
                path == null || path.isEmpty() ? "/" : path,
                Objects.toString(uri.getEscapedQuery(), ""));
    }

    private static HttpMessage read(MessageReader reader, int messageId) {
        try {
            return reader.read(messageId);
        } catch (Exception e) {
            LOGGER.debug("Failed to read the message {}:", messageId, e);
            return null;
        }
    }

    /**
     * Tells whether a message with the given initiator is evaluated.
     *
     * @param poll {@code true} if the verification polls, {@code false} otherwise.
     * @param initiator the initiator of the message.
     * @return {@code true} if it is evaluated, {@code false} otherwise.
     */
    static boolean isEvaluated(boolean poll, int initiator) {
        if (poll) {
            return initiator == HttpSender.AUTHENTICATION_POLL_INITIATOR;
        }
        return !InitiatorHistoryType.isAuthentication(initiator);
    }

    /**
     * Gets the authentication state of the given message, using the indicators of the given method,
     * as the core does but without side effects.
     *
     * <ul>
     *   <li>The logged in indicator matches: logged in.
     *   <li>There is a logged out indicator which does not match: unknown.
     *   <li>Otherwise: logged out.
     * </ul>
     *
     * With no indicators, a strategy which does not use them (auto-detect), or no content to test
     * (e.g. no response), it is unknown. The poll responses are tested as with every response.
     *
     * @param method the authentication method, with the verification.
     * @param msg the message.
     * @return the authentication state.
     */
    static State getState(AuthenticationMethod method, HttpMessage msg) {
        Pattern loggedIn = method.getLoggedInIndicatorPattern();
        Pattern loggedOut = method.getLoggedOutIndicatorPattern();
        AuthCheckingStrategy strategy = method.getAuthCheckingStrategy();
        if (strategy == null
                || strategy == AuthCheckingStrategy.AUTO_DETECT
                || (loggedIn == null && loggedOut == null)) {
            return State.UNKNOWN;
        }
        // The poll responses are tested as every response is.
        List<String> content =
                AuthReportData.getContentToTest(
                        strategy == AuthCheckingStrategy.POLL_URL
                                ? AuthCheckingStrategy.EACH_RESP
                                : strategy,
                        msg);
        if (content.isEmpty()) {
            return State.UNKNOWN;
        }
        if (Boolean.TRUE.equals(AuthReportData.matches(loggedIn, content))) {
            return State.LOGGED_IN;
        }
        if (Boolean.FALSE.equals(AuthReportData.matches(loggedOut, content))) {
            return State.UNKNOWN;
        }
        return State.LOGGED_OUT;
    }
}
