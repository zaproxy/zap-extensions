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
package org.zaproxy.addon.postmantest;

import java.util.Optional;
import java.util.function.Supplier;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.zaproxy.addon.dev.ExtensionDev;
import org.zaproxy.addon.dev.TestProxyServer;
import org.zaproxy.addon.dev.TokenAuthDirectory;

/** Plugs the test apps for the Postman add-on into the dev add-on's test server. */
public class ExtensionPostmanTest extends ExtensionAdaptor {

    public static final String NAME = "ExtensionPostmanTest";

    static final String PARENT_PATH = "postman";
    static final String SIMPLE_AUTH_NAME = "simple-auth";
    static final String TEST_API_PAGE = "test-api";

    private final Supplier<Optional<TestProxyServer>> serverSupplier;
    private TestProxyServer server;

    public ExtensionPostmanTest() {
        this(ExtensionPostmanTest::getDevServer);
    }

    ExtensionPostmanTest(Supplier<Optional<TestProxyServer>> serverSupplier) {
        super(NAME);
        this.serverSupplier = serverSupplier;
    }

    private static Optional<TestProxyServer> getDevServer() {
        return Optional.ofNullable(
                        Control.getSingleton()
                                .getExtensionLoader()
                                .getExtension(ExtensionDev.class))
                .flatMap(ExtensionDev::getTestServer);
    }

    @Override
    public void postInit() {
        if (server == null) {
            serverSupplier
                    .get()
                    .ifPresent(
                            s -> {
                                server = s;
                                s.addDirectory(
                                        PARENT_PATH,
                                        new TokenAuthDirectory(s, SIMPLE_AUTH_NAME, TEST_API_PAGE));
                            });
        }
    }

    @Override
    public void unload() {
        if (server != null) {
            server.removeDirectory(PARENT_PATH + "/" + SIMPLE_AUTH_NAME);
            server = null;
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }
}
