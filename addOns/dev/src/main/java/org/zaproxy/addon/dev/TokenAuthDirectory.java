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

import java.util.Arrays;

/**
 * A directory with a JSON login, which returns a token, and the given pages, which are only
 * accessible with that token in the {@code Authorization} header. The {@code counts} page returns
 * the number of authorised and unauthorised requests to those pages.
 *
 * @see JsonTokenLoginPage
 * @see TokenVerificationPage
 * @see TokenProtectedPage
 * @see TokenAccessCountsPage
 */
public class TokenAuthDirectory extends TestAuthDirectory {

    public static final String LOGIN_PAGE = "login";
    public static final String USER_PAGE = "user";
    public static final String COUNTS_PAGE = "counts";

    public TokenAuthDirectory(TestProxyServer server, String name, String... protectedPages) {
        super(server, name);
        addPage(new JsonTokenLoginPage(server, LOGIN_PAGE));
        addPage(new TokenVerificationPage(server, USER_PAGE));
        TokenProtectedPage[] pages =
                Arrays.stream(protectedPages)
                        .map(page -> new TokenProtectedPage(server, page))
                        .toArray(TokenProtectedPage[]::new);
        Arrays.stream(pages).forEach(this::addPage);
        addPage(new TokenAccessCountsPage(server, COUNTS_PAGE, pages));
    }
}
