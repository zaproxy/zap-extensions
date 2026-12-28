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
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A directory with a JSON login, which returns a token, and the given pages, which are only
 * accessible with that token in the {@code Authorization} header. The {@code counts} page returns
 * the number of authorised and unauthorised requests to those pages.
 *
 * <p>The {@code config} page allows to make all of the tokens be rejected after a number of
 * authorised requests to the pages, by the pages and the verification page, which simulates a
 * session that is revoked and can not be recovered by logging in again.
 *
 * @see JsonTokenLoginPage
 * @see TokenVerificationPage
 * @see TokenProtectedPage
 * @see TokenAccessCountsPage
 * @see TokenAuthConfigPage
 */
public class TokenAuthDirectory extends TestAuthDirectory {

    public static final String LOGIN_PAGE = "login";
    public static final String USER_PAGE = "user";
    public static final String COUNTS_PAGE = "counts";
    public static final String CONFIG_PAGE = "config";

    private final AtomicInteger accepted = new AtomicInteger();
    private volatile int failAfter;

    public TokenAuthDirectory(TestProxyServer server, String name, String... protectedPages) {
        super(server, name);
        // Reset with the state, so a value set by a plan does not affect the next one.
        onReset(() -> setFailAfter(0));
        addPage(new JsonTokenLoginPage(server, LOGIN_PAGE));
        addPage(new TokenVerificationPage(server, USER_PAGE));
        TokenProtectedPage[] pages =
                Arrays.stream(protectedPages)
                        .map(page -> new TokenProtectedPage(server, page))
                        .toArray(TokenProtectedPage[]::new);
        Arrays.stream(pages).forEach(this::addPage);
        addPage(new TokenAccessCountsPage(server, COUNTS_PAGE, pages));
        addPage(new TokenAuthConfigPage(server, CONFIG_PAGE));
    }

    /**
     * Gets the user of the given token, if accepted. Once {@code failAfter} accesses were accepted
     * all of the tokens are rejected, for accesses and verifications.
     */
    @Override
    public String getAcceptedUser(String token, boolean countAccess) {
        String user = getUser(token);
        int limit = failAfter;
        if (user == null || limit <= 0) {
            return user;
        }
        int previous =
                countAccess
                        ? accepted.getAndUpdate(count -> count < limit ? count + 1 : count)
                        : accepted.get();
        return previous < limit ? user : null;
    }

    int getFailAfter() {
        return failAfter;
    }

    int getAcceptedCount() {
        return accepted.get();
    }

    /**
     * Sets the number of authorised accesses after which all of the tokens are rejected, restarting
     * the count.
     *
     * @param failAfter the number of accesses, zero (or less) to never reject them.
     */
    void setFailAfter(int failAfter) {
        this.failAfter = Math.max(0, failAfter);
        accepted.set(0);
    }
}
