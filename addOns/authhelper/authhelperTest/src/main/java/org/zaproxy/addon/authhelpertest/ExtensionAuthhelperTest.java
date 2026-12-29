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
package org.zaproxy.addon.authhelpertest;

import java.util.Optional;
import java.util.function.Supplier;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.zaproxy.addon.authhelpertest.authreport.AuthReportDir;
import org.zaproxy.addon.authhelpertest.multistep.MultiStepAuthDir;
import org.zaproxy.addon.authhelpertest.verifyfails.VerifyFailsDir;
import org.zaproxy.addon.dev.ExtensionDev;
import org.zaproxy.addon.dev.TestProxyServer;
import org.zaproxy.zap.extension.script.ExtensionScript;

/**
 * Plugs the test apps for the authhelper add-on into the dev add-on's test server, and adds the
 * shared script which checks the authentication reports ({@link AuthReportCheckScript}).
 *
 * <p>The mock LLM rule set is provided as a file, see the {@code zapHomeFiles}.
 */
public class ExtensionAuthhelperTest extends ExtensionAdaptor {

    public static final String NAME = "ExtensionAuthhelperTest";

    static final String AUTH_PARENT_PATH = "auth";
    static final String MULTI_STEP_AUTH_NAME = "multi-step-auth";
    static final String VERIFY_FAILS_NAME = "verify-fails";
    static final String AUTH_REPORT_NAME = "auth-report";

    private final Supplier<Optional<TestProxyServer>> serverSupplier;
    private final Supplier<Optional<ExtensionScript>> extScriptSupplier;
    private final AuthReportCheckScript checkScript = new AuthReportCheckScript();
    private TestProxyServer server;

    public ExtensionAuthhelperTest() {
        this(ExtensionAuthhelperTest::getDevServer, ExtensionAuthhelperTest::getExtScript);
    }

    ExtensionAuthhelperTest(Supplier<Optional<TestProxyServer>> serverSupplier) {
        this(serverSupplier, Optional::empty);
    }

    ExtensionAuthhelperTest(
            Supplier<Optional<TestProxyServer>> serverSupplier,
            Supplier<Optional<ExtensionScript>> extScriptSupplier) {
        super(NAME);
        this.serverSupplier = serverSupplier;
        this.extScriptSupplier = extScriptSupplier;
    }

    private static Optional<ExtensionScript> getExtScript() {
        return Optional.ofNullable(
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionScript.class));
    }

    private static Optional<TestProxyServer> getDevServer() {
        return Optional.ofNullable(
                        Control.getSingleton()
                                .getExtensionLoader()
                                .getExtension(ExtensionDev.class))
                .flatMap(ExtensionDev::getTestServer);
    }

    // The dev add-on creates its server when it is hooked, which can be after this extension is
    // hooked, so plug in once all of the extensions have been initialised.
    @Override
    public synchronized void postInit() {
        if (server == null) {
            serverSupplier
                    .get()
                    .ifPresent(
                            s -> {
                                s.addDirectory(
                                        AUTH_PARENT_PATH,
                                        new MultiStepAuthDir(s, MULTI_STEP_AUTH_NAME));
                                s.addDirectory(
                                        AUTH_PARENT_PATH, new VerifyFailsDir(s, VERIFY_FAILS_NAME));
                                s.addDirectory(
                                        AUTH_PARENT_PATH, new AuthReportDir(s, AUTH_REPORT_NAME));
                                server = s;
                            });
        }
        // The script engines are registered when their extensions are hooked.
        extScriptSupplier.get().ifPresent(checkScript::add);
    }

    @Override
    public synchronized void unload() {
        extScriptSupplier.get().ifPresent(checkScript::remove);
        if (server != null) {
            server.removeDirectory(AUTH_PARENT_PATH + "/" + MULTI_STEP_AUTH_NAME);
            server.removeDirectory(AUTH_PARENT_PATH + "/" + VERIFY_FAILS_NAME);
            server.removeDirectory(AUTH_PARENT_PATH + "/" + AUTH_REPORT_NAME);
            server.removeDomainHandler(AuthReportDir.LOGIN_DOMAIN);
            server = null;
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }
}
