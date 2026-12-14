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
package org.zaproxy.addon.dev.api.openapi.simpleAuth;

import static org.hamcrest.CoreMatchers.instanceOf;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.mockito.Mockito.mock;

import org.junit.jupiter.api.Test;
import org.zaproxy.addon.dev.JsonTokenLoginPage;
import org.zaproxy.addon.dev.TestProxyServer;
import org.zaproxy.addon.dev.TokenAccessCountsPage;
import org.zaproxy.addon.dev.TokenAuthConfigPage;
import org.zaproxy.addon.dev.TokenAuthDirectory;
import org.zaproxy.addon.dev.TokenProtectedPage;
import org.zaproxy.addon.dev.TokenVerificationPage;

/** Unit test for {@link OpenApiSimpleAuthDir}. */
class OpenApiSimpleAuthDirUnitTest {

    @Test
    void shouldHaveTheTokenAuthPages() {
        // Given / When
        OpenApiSimpleAuthDir dir =
                new OpenApiSimpleAuthDir(mock(TestProxyServer.class), "simple-auth");
        // Then
        assertThat(
                dir.getPage(TokenAuthDirectory.LOGIN_PAGE),
                is(instanceOf(JsonTokenLoginPage.class)));
        assertThat(
                dir.getPage(TokenAuthDirectory.USER_PAGE),
                is(instanceOf(TokenVerificationPage.class)));
        assertThat(
                dir.getPage(OpenApiSimpleAuthDir.TEST_API_PAGE),
                is(instanceOf(TokenProtectedPage.class)));
        assertThat(
                dir.getPage(TokenAuthDirectory.COUNTS_PAGE),
                is(instanceOf(TokenAccessCountsPage.class)));
        assertThat(
                dir.getPage(TokenAuthDirectory.CONFIG_PAGE),
                is(instanceOf(TokenAuthConfigPage.class)));
    }
}
