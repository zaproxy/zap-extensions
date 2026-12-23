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
package org.zaproxy.addon.authhelper.internal;

import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpSender;

/** Maps the initiators of the messages to the history types they are saved with. */
public final class InitiatorHistoryType {

    /**
     * The initiator of the synthetic messages that record the exchanges with an LLM during the
     * authentication, chosen to not clash with the {@link HttpSender} initiators.
     */
    public static final int LLM_EXCHANGE_INITIATOR = 1000;

    private InitiatorHistoryType() {}

    /**
     * Gets the history type of the messages sent by the given initiator, for example to import the
     * messages of the diagnostics. Only the types added to the History tab are used, so that the
     * messages are listed there: the authentication initiators (including the exchanges with an
     * LLM) are authentication messages, the manual requests are ZAP user messages, and all others
     * are proxied. Unlike the proxied and ZAP user messages, the authentication messages are
     * removed from the History tab when it is filtered, and are not searched.
     *
     * @param initiator the initiator, might be {@code null}.
     * @return the history type, {@link HistoryReference#TYPE_PROXIED} if the initiator is {@code
     *     null} or has no type added to the History tab.
     */
    public static int getHistoryType(Integer initiator) {
        if (initiator == null) {
            return HistoryReference.TYPE_PROXIED;
        }
        if (isAuthentication(initiator)) {
            return HistoryReference.TYPE_AUTHENTICATION;
        }
        return initiator == HttpSender.MANUAL_REQUEST_INITIATOR
                ? HistoryReference.TYPE_ZAP_USER
                : HistoryReference.TYPE_PROXIED;
    }

    /**
     * Tells whether the given initiator is an authentication one, that is, the messages it sends
     * authenticate (including the authentication helper and the exchanges with an LLM) or verify
     * (poll) the authentication.
     *
     * @param initiator the initiator.
     * @return {@code true} if it is an authentication initiator, {@code false} otherwise.
     */
    public static boolean isAuthentication(int initiator) {
        return initiator == HttpSender.AUTHENTICATION_INITIATOR
                || initiator == HttpSender.AUTHENTICATION_HELPER_INITIATOR
                || initiator == HttpSender.AUTHENTICATION_POLL_INITIATOR
                || initiator == LLM_EXCHANGE_INITIATOR;
    }
}
