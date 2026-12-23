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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpSender;

/** Unit test for {@link InitiatorHistoryType}. */
class InitiatorHistoryTypeUnitTest {

    @Test
    void shouldBeProxiedWithoutInitiator() {
        assertThat(
                InitiatorHistoryType.getHistoryType(null),
                is(equalTo(HistoryReference.TYPE_PROXIED)));
    }

    @ParameterizedTest
    @CsvSource({
        HttpSender.PROXY_INITIATOR + "," + HistoryReference.TYPE_PROXIED,
        HttpSender.ACTIVE_SCANNER_INITIATOR + "," + HistoryReference.TYPE_PROXIED,
        HttpSender.SPIDER_INITIATOR + "," + HistoryReference.TYPE_PROXIED,
        HttpSender.FUZZER_INITIATOR + "," + HistoryReference.TYPE_PROXIED,
        HttpSender.AUTHENTICATION_INITIATOR + "," + HistoryReference.TYPE_AUTHENTICATION,
        HttpSender.MANUAL_REQUEST_INITIATOR + "," + HistoryReference.TYPE_ZAP_USER,
        HttpSender.ACCESS_CONTROL_SCANNER_INITIATOR + "," + HistoryReference.TYPE_PROXIED,
        HttpSender.AJAX_SPIDER_INITIATOR + "," + HistoryReference.TYPE_PROXIED,
        HttpSender.AUTHENTICATION_HELPER_INITIATOR + "," + HistoryReference.TYPE_AUTHENTICATION,
        HttpSender.AUTHENTICATION_POLL_INITIATOR + "," + HistoryReference.TYPE_AUTHENTICATION,
        HttpSender.OAST_INITIATOR + "," + HistoryReference.TYPE_PROXIED,
        HttpSender.PARAM_DIGGER_INITIATOR + "," + HistoryReference.TYPE_PROXIED,
        HttpSender.CLIENT_SPIDER_INITIATOR + "," + HistoryReference.TYPE_PROXIED,
        HttpSender.BEAN_SHELL_INITIATOR + "," + HistoryReference.TYPE_PROXIED,
        InitiatorHistoryType.LLM_EXCHANGE_INITIATOR + "," + HistoryReference.TYPE_AUTHENTICATION,
        "999," + HistoryReference.TYPE_PROXIED
    })
    void shouldMapInitiatorToHistoryType(int initiator, int historyType) {
        assertThat(InitiatorHistoryType.getHistoryType(initiator), is(equalTo(historyType)));
    }
}
