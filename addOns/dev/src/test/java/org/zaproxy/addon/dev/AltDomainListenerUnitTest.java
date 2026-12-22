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
package org.zaproxy.addon.dev;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.zap.network.HttpSenderListener;

/** Unit test for {@link AltDomainListener}. */
class AltDomainListenerUnitTest {

    private static final String DOMAIN = "https://handled.zap";

    private final AltDomainListener altDomainListener = new AltDomainListener();

    @Test
    void shouldPassRequestsToListenerOfDomain() throws Exception {
        // Given
        HttpSenderListener listener = mock(HttpSenderListener.class);
        altDomainListener.addDomainListener(DOMAIN, listener);
        HttpMessage msg = request(DOMAIN + "/page");

        // When
        altDomainListener.onHttpRequestSend(msg, 1, null);

        // Then
        verify(listener).onHttpRequestSend(msg, 1, null);
    }

    @Test
    void shouldNotPassRequestsToRemovedListener() throws Exception {
        // Given
        HttpSenderListener listener = mock(HttpSenderListener.class);
        altDomainListener.addDomainListener(DOMAIN, listener);
        HttpMessage msg = request(DOMAIN + "/page");

        // When
        altDomainListener.removeDomainListener(DOMAIN);
        altDomainListener.onHttpRequestSend(msg, 1, null);

        // Then
        verify(listener, never()).onHttpRequestSend(any(), anyInt(), any());
    }

    private static HttpMessage request(String url) throws Exception {
        return new HttpMessage(new HttpRequestHeader("GET " + url + " HTTP/1.1\r\n\r\n"));
    }
}
