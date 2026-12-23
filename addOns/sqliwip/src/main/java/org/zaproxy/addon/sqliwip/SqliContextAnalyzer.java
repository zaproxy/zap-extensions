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

import java.util.regex.Pattern;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.sqliwip.ParameterContext.ValueShape;

/** Analyzes baseline response to infer parameter context (numeric, string, etc.). */
public class SqliContextAnalyzer {

    private static final Pattern NUMERIC_VALUE = Pattern.compile("^\\d+$");
    private static final Pattern DATE_VALUE = Pattern.compile("^\\d{4}-\\d{1,2}-\\d{1,2}$");

    /**
     * The benign control value for a parameter: one a working page accepts, whether the query
     * quotes the value or not. A number gets a leading zero ({@code 01}), which keeps its value and
     * cannot overflow the way an appended digit can, and a date keeps its shape with the day
     * changed, so neither is a type error in a quoted or an unquoted comparison. Anything else gets
     * {@link ScanContext#CONTROL_SUFFIX}.
     */
    public static String controlValue(String originalValue, ValueShape shape) {
        return switch (shape) {
            case NUMERIC -> "0" + originalValue;
            case DATE -> withDayOne(originalValue);
            case TEXT -> originalValue + ScanContext.CONTROL_SUFFIX;
        };
    }

    /** The date with its day set to the first of the month, in the same one or two digits. */
    private static String withDayOne(String date) {
        int dayStart = date.lastIndexOf('-') + 1;
        return date.substring(0, dayStart) + (date.length() - dayStart == 2 ? "01" : "1");
    }

    /**
     * Analyzes the baseline response to detect parameter context hints.
     *
     * @param originalValue the un-injected parameter value
     * @param baselineMsg the HTTP message from the baseline request
     * @return ParameterContext with detection hints
     */
    public static ParameterContext analyze(String originalValue, HttpMessage baselineMsg) {
        boolean isNumericContext = NUMERIC_VALUE.matcher(originalValue).matches();
        boolean isStringLiteralContext = !isNumericContext;
        ValueShape shape;
        if (isNumericContext) {
            shape = ValueShape.NUMERIC;
        } else if (DATE_VALUE.matcher(originalValue).matches()) {
            shape = ValueShape.DATE;
        } else {
            shape = ValueShape.TEXT;
        }
        return new ParameterContext(isNumericContext, isStringLiteralContext, shape);
    }
}
