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
package org.zaproxy.addon.sqliwip;

/**
 * Analysis hints for a parameter, guiding payload selection and strategy ordering.
 *
 * @param isNumericContext whether the parameter's value looks numeric
 * @param isStringLiteralContext whether the parameter's value is likely a quoted string literal
 * @param valueShape what the original value looks like, independent of how the query quotes it
 */
public record ParameterContext(
        boolean isNumericContext, boolean isStringLiteralContext, ValueShape valueShape) {

    /** What a parameter's original value looks like. */
    public enum ValueShape {
        /** Digits only, typically compared unquoted. */
        NUMERIC,
        /** An ISO-style date, which applications both quote and leave unquoted. */
        DATE,
        /** Anything else. */
        TEXT
    }
}
