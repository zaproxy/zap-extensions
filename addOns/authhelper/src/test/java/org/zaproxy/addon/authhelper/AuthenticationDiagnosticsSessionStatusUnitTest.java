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
package org.zaproxy.addon.authhelper;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;

import java.time.Instant;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Unit test for the session status hook of {@link AuthenticationDiagnostics}. */
class AuthenticationDiagnosticsSessionStatusUnitTest {

    @AfterEach
    void tearDown() {
        AuthenticationDiagnostics.setSessionStatusHook(null);
    }

    @Test
    void shouldNotBeSessionStatusWithoutHook() {
        assertThat(AuthenticationDiagnostics.isSessionStatus("context"), is(equalTo(false)));
        assertThat(AuthenticationDiagnostics.getSessionStatusStart("context"), is(nullValue()));
    }

    @Test
    void shouldUseHookForSessionStatus() {
        // Given
        Instant start = Instant.now();
        AuthenticationDiagnostics.setSessionStatusHook(c -> "context".equals(c) ? start : null);

        // When / Then
        assertThat(AuthenticationDiagnostics.isSessionStatus("context"), is(equalTo(true)));
        assertThat(AuthenticationDiagnostics.getSessionStatusStart("context"), is(equalTo(start)));
        assertThat(AuthenticationDiagnostics.isSessionStatus("other"), is(equalTo(false)));
        assertThat(AuthenticationDiagnostics.getSessionStatusStart("other"), is(nullValue()));
    }
}
