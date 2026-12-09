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
package org.zaproxy.addon.sqliwip.strategies;

import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.sqliwip.DbErrorSignatures;
import org.zaproxy.addon.sqliwip.ScanContext;

/**
 * Guards the techniques that treat a database error response as evidence against pages that error
 * on any input.
 *
 * <p>It deliberately does not veto a signature hit just because the control looks like the baseline
 * while the attack does not: that is also exactly the shape of a genuine error-based injection
 * (normal page for a benign value, database error for a quote).
 */
public final class StrictInputValidationGuard {

    private StrictInputValidationGuard() {}

    /**
     * Whether a value with no SQL metacharacters at all (the scan's cached control value) already
     * makes the page answer with a database error signature. Such a page errors on anything, so a
     * signature match on an attack payload says nothing about the payload.
     *
     * @param context the scan context
     * @return true if the cached control response carries a database error signature
     */
    public static boolean errorsOnBenignInput(ScanContext context) {
        HttpMessage controlMsg = context.getCachedControl();
        return controlMsg != null
                && DbErrorSignatures.identify(controlMsg.getResponseBody().toString()).isPresent();
    }
}
