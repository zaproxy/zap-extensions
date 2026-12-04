/*
 * Zed Attack Proxy (ZAP) and its related class files.
 *
 * ZAP is an HTTP/HTTPS proxy for assessing web application security.
 *
 * Copyright 2025 The ZAP Development Team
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
package org.zaproxy.addon.authhelper.internal;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import lombok.Getter;
import lombok.Setter;
import org.apache.commons.httpclient.URIException;
import org.apache.commons.lang3.StringUtils;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpStatusCode;
import org.zaproxy.addon.authhelper.AuthUtils;
import org.zaproxy.addon.authhelper.ExtensionAuthhelper;
import org.zaproxy.addon.authhelper.HeaderBasedSessionManagementMethodType;
import org.zaproxy.addon.authhelper.HistoryProvider;
import org.zaproxy.addon.authhelper.SessionManagementRequestDetails;
import org.zaproxy.addon.authhelper.SessionToken;
import org.zaproxy.addon.network.server.HttpMessageHandler;
import org.zaproxy.addon.network.server.HttpMessageHandlerContext;
import org.zaproxy.zap.authentication.AuthenticationCredentials;
import org.zaproxy.zap.authentication.GenericAuthenticationCredentials;
import org.zaproxy.zap.authentication.UsernamePasswordAuthenticationCredentials;
import org.zaproxy.zap.model.SessionStructure;
import org.zaproxy.zap.users.User;
import org.zaproxy.zap.utils.Pair;

public final class ClientSideHandler implements HttpMessageHandler {

    private static final Logger LOGGER = LogManager.getLogger(ClientSideHandler.class);

    private static Pattern KV_PAIR_PATTERN = Pattern.compile("\\{%([^:]+):([^%]+)%}");

    /** The name of the username parameter of generic credentials, as used by Client Scripts. */
    static final String CREDENTIALS_PARAM_USERNAME = "username";

    /** The name of the password parameter of generic credentials, as used by Client Scripts. */
    static final String CREDENTIALS_PARAM_PASSWORD = "password";

    private final User user;
    private AuthRequestDetails authReq;
    private volatile HttpMessage lastPageMsg;
    private int firstHrefId;

    @Setter private HistoryProvider historyProvider = ExtensionAuthhelper.getHistoryProvider();

    public ClientSideHandler(User user) {
        this.user = user;
    }

    private record Credentials(String username, String password) {}

    /** Gets the user's credentials, every time as they can be changed. */
    private Credentials getCredentials() {
        AuthenticationCredentials creds = user.getAuthenticationCredentials();
        if (creds instanceof UsernamePasswordAuthenticationCredentials upCreds) {
            return new Credentials(upCreds.getUsername(), upCreds.getPassword());
        }
        if (creds instanceof GenericAuthenticationCredentials genericCreds) {
            return new Credentials(
                    genericCreds.getParam(CREDENTIALS_PARAM_USERNAME),
                    genericCreds.getParam(CREDENTIALS_PARAM_PASSWORD));
        }
        return new Credentials(null, null);
    }

    /**
     * Gets the user this handler was created for.
     *
     * @return the user
     */
    public User getUser() {
        return user;
    }

    private boolean isPost(HttpMessage msg) {
        return HttpRequestHeader.POST.equals(msg.getRequestHeader().getMethod());
    }

    private static boolean containsCredential(String contents, String credential) {
        return StringUtils.isNotEmpty(credential)
                && containsMaybeEncodedString(contents, credential);
    }

    private static boolean isPage(HttpMessage msg) {
        return HttpStatusCode.isSuccess(msg.getResponseHeader().getStatusCode())
                && msg.getResponseHeader().isHtml();
    }

    private static boolean containsMaybeEncodedString(String contents, String testStr) {
        return contents.contains(testStr)
                || contents.contains(ExtensionAuthhelper.urlEncode(testStr));
    }

    @Override
    public void handleMessage(HttpMessageHandlerContext ctx, HttpMessage msg) {

        if (ctx.isFromClient()) {
            return;
        }
        historyProvider.addAuthMessageToHistory(msg);
        if (firstHrefId == 0 && msg.getHistoryRef() != null) {
            // Backstop for looping back through the history
            firstHrefId = msg.getHistoryRef().getHistoryId();
        }

        if (!user.getContext().isIncluded(msg.getRequestHeader().getURI().toString())) {
            String reqBody = msg.getRequestBody().toString();
            Credentials creds = getCredentials();
            if (isPost(msg)
                    && containsCredential(reqBody, creds.username())
                    && containsCredential(reqBody, creds.password())
                    && AuthUtils.getSessionManagementDetailsForContext(user.getContext().getId())
                            != null
                    && !AuthUtils.isAuthProvider(msg)) {
                // The app is sending user creds to another site. Assume this is part of the valid
                // auth flow and add to the context
                try {
                    String site = SessionStructure.getHostName(msg);
                    user.getContext().addIncludeInContextRegex(site + ".*");
                    LOGGER.info(
                            "Adding site {} to context, as configured for session auto-detection and credentials posted to it",
                            site);
                } catch (URIException e) {
                    // Very unexpected
                    LOGGER.error(e.getMessage(), e);
                    return;
                }
            } else {
                // Not in the context, no creds, not relevant
                return;
            }
        }
        AuthRequestDetails candidate = new AuthRequestDetails(msg);

        List<Pair<String, String>> headerConfigs = null;

        if (user.getContext().getSessionManagementMethod()
                instanceof
                HeaderBasedSessionManagementMethodType.HeaderBasedSessionManagementMethod smgmt) {
            headerConfigs = smgmt.getHeaderConfigs();
        }

        if (candidate.isBetterThan(authReq, headerConfigs)) {
            LOGGER.debug(
                    "Found better auth candidate {} {}",
                    msg.getRequestHeader().getMethod(),
                    msg.getRequestHeader().getURI());
            setAuthReq(candidate);
        }

        Set<SessionToken> reqSessionTokens = AuthUtils.getRequestSessionTokens(msg, headerConfigs);
        Set<SessionToken> unkSessionTokens = new HashSet<>();
        for (SessionToken token : reqSessionTokens) {
            if (SessionToken.COOKIE_SOURCE.equals(token.getSource())) {
                // Cookies are maintained separately
                continue;
            }

            AuthUtils.recordRequestSessionToken(
                    user.getContext(), token.getKey(), token.getValue());

            if (AuthUtils.containsSessionToken(token.getValue()) == null) {
                unkSessionTokens.add(token);
            }
        }
        for (SessionToken st : unkSessionTokens) {
            // See if we can find the reqs for the unknown session tokens, then see if they are
            // better than the current one
            SessionManagementRequestDetails smReqDetails =
                    AuthUtils.findSessionTokenSource(st.getValue(), firstHrefId);
            if (smReqDetails != null) {
                candidate = new AuthRequestDetails(smReqDetails.getMsg());
                if (candidate.isBetterThan(authReq, headerConfigs)) {
                    LOGGER.debug(
                            "Found better auth candidate {} {}",
                            msg.getRequestHeader().getMethod(),
                            msg.getRequestHeader().getURI());
                    setAuthReq(candidate);
                }
            }
        }
        if (isPage(msg)) {
            lastPageMsg = msg;
        }
    }

    private void setAuthReq(AuthRequestDetails authReq) {
        this.authReq = authReq;
        // Only the pages after the authentication request are relevant
        lastPageMsg = null;
    }

    protected AuthRequestDetails getAuthReqDetails() {
        return authReq;
    }

    public HttpMessage getAuthMsg() {
        if (authReq != null) {
            return authReq.getMsg();
        }
        return null;
    }

    /**
     * Gets the last successful HTML response in the context since the authentication request,
     * normally the page the browser ended up on after logging in.
     *
     * @return the message, or {@code null} if none
     */
    public HttpMessage getLastPageMsg() {
        return lastPageMsg;
    }

    public void resetAuthMsg() {
        this.authReq = null;
        this.lastPageMsg = null;
        this.firstHrefId = 0;
    }

    protected static boolean isBetterThan(
            SessionManagementRequestDetails smrd1, SessionManagementRequestDetails smrd2) {
        if (smrd2 == null) {
            return true;
        }
        if (smrd1.getConfidence() > smrd2.getConfidence()) {
            return true;
        }
        if (smrd1.getConfidence() < smrd2.getConfidence()) {
            return false;
        }
        return smrd1.getTokens().size() > smrd2.getTokens().size();
    }

    protected static List<Pair<String, String>> extractKeyValuePairs(String input) {
        List<Pair<String, String>> keyValuePairs = new ArrayList<>();
        Matcher matcher = KV_PAIR_PATTERN.matcher(input);

        while (matcher.find()) {
            keyValuePairs.add(new Pair<>(matcher.group(1), matcher.group(2)));
        }

        return keyValuePairs;
    }

    protected static int messageTokenCount(HttpMessage msg, List<Pair<String, String>> kvPairs) {
        int count = 0;
        Collection<SessionToken> tokens = AuthUtils.getAllTokens(msg, false).values();

        for (Pair<String, String> kvPair : kvPairs) {
            for (SessionToken token : tokens) {
                if (token.getSource().equals(kvPair.first)
                        && token.getKey().equals(kvPair.second)) {
                    count++;
                    break;
                }
            }
        }
        return count;
    }

    @Getter
    class AuthRequestDetails {
        private HttpMessage msg;
        private boolean incUsername;
        private boolean incPassword;

        public AuthRequestDetails(HttpMessage msg) {
            this.msg = msg;
            String body = msg.getRequestBody().toString();
            Credentials creds = getCredentials();
            incUsername =
                    StringUtils.isNotBlank(creds.username())
                            && containsCredential(body, creds.username());
            incPassword =
                    StringUtils.isNotBlank(creds.password())
                            && containsCredential(body, creds.password());
        }

        /**
         * Is this a better candidate for the authentication request than the supplied
         * AuthRequestDetails.
         *
         * @param ard the details to compare with
         * @param headerConfigs - cannot cache these as they may change when session management
         *     auto-detect used
         * @return true if this is a better candidate than the supplied one.
         */
        public boolean isBetterThan(
                AuthRequestDetails ard, List<Pair<String, String>> headerConfigs) {
            int statusCode = msg.getResponseHeader().getStatusCode();
            if (HttpStatusCode.isClientError(statusCode)
                    || HttpStatusCode.isServerError(statusCode)) {
                // Ignore all error responses
                return false;
            }
            if (ard == null) {
                return true;
            }
            // Including the right tokens is the most important thing, assuming there are any
            // relevant ones
            if (headerConfigs != null) {
                List<Pair<String, String>> kvPairs = new ArrayList<>();
                for (Pair<String, String> pair : headerConfigs) {
                    if (HttpHeader.COOKIE.equalsIgnoreCase(pair.first)) {
                        // We track cookies directly
                        continue;
                    }
                    // Most of the time we'd just expect one token, but we need to cope with an
                    // arbitrary number
                    kvPairs.addAll(extractKeyValuePairs(pair.second));
                }
                if (messageTokenCount(msg, kvPairs) > messageTokenCount(ard.getMsg(), kvPairs)) {
                    return true;
                }
            }
            if (this.incPassword && !ard.incPassword) {
                return true;
            }
            if (this.incUsername && !ard.incUsername) {
                return true;
            }
            if (isPost(msg) && !isPost(ard.getMsg())) {
                return true;
            }
            // Default to the current one so we always choose the oldest most relevant request
            return false;
        }
    }
}
