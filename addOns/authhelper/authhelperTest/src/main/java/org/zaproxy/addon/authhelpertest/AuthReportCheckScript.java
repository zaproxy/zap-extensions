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

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.zaproxy.zap.extension.script.ExtensionScript;
import org.zaproxy.zap.extension.script.ScriptWrapper;

/**
 * The standalone script which checks the authentication report written by a plan, shared by the
 * plans of this and other test add-ons, which run it by name with a {@code script} job.
 *
 * <p>It is added without a file, so it is not saved in the configuration.
 */
public class AuthReportCheckScript {

    /** The name of the script, which the plans run. */
    public static final String NAME = "auth-report-check";

    static final String ENGINE_NAME = "Graal.js";
    static final String RESOURCE = "auth-report-check.js";

    private static final Logger LOGGER = LogManager.getLogger(AuthReportCheckScript.class);

    private ScriptWrapper script;

    /**
     * Adds the script, unless there is already a script with the same name, which is kept.
     *
     * @param extScript the script extension.
     */
    public void add(ExtensionScript extScript) {
        if (script != null) {
            return;
        }
        if (extScript.getScript(NAME) != null) {
            LOGGER.warn("A script named {} already exists, not adding the shared one.", NAME);
            return;
        }
        ScriptWrapper sw =
                new ScriptWrapper(
                        NAME,
                        "",
                        ENGINE_NAME,
                        extScript.getScriptType(ExtensionScript.TYPE_STANDALONE),
                        true,
                        null);
        sw.setContents(getContents());
        extScript.addScript(sw, false);
        script = sw;
    }

    /**
     * Removes the script, if it was added.
     *
     * @param extScript the script extension.
     */
    public void remove(ExtensionScript extScript) {
        if (script != null) {
            extScript.removeScript(script);
            script = null;
        }
    }

    static String getContents() {
        try (InputStream in = AuthReportCheckScript.class.getResourceAsStream(RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + RESOURCE);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
