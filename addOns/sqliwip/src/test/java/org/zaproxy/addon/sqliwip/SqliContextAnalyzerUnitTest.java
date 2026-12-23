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

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.is;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.zaproxy.addon.sqliwip.ParameterContext.ValueShape;

/** Unit test for {@link SqliContextAnalyzer}. */
class SqliContextAnalyzerUnitTest {

    @ParameterizedTest
    @CsvSource({
        "1,NUMERIC",
        "12345,NUMERIC",
        "2010-02-02,DATE",
        "2010-2-2,DATE",
        "jsmith,TEXT",
        "1_000,TEXT",
        "2010-02-02 10:00,TEXT",
        "'',TEXT"
    })
    void shouldClassifyTheValueShape(String value, ValueShape expected) {
        // When
        ParameterContext context = SqliContextAnalyzer.analyze(value.replace("''", ""), null);
        // Then
        assertThat(context.valueShape(), is(equalTo(expected)));
        assertThat(context.isNumericContext(), is(expected == ValueShape.NUMERIC));
    }

    @ParameterizedTest
    @CsvSource({
        "1,NUMERIC,01",
        "042,NUMERIC,0042",
        "2147483647,NUMERIC,02147483647",
        "2010-02-15,DATE,2010-02-01",
        "2010-2-15,DATE,2010-2-01",
        "2010-2-5,DATE,2010-2-1",
        "jsmith,TEXT,jsmith_safe_control"
    })
    void shouldBuildAControlValueThatIsValidQuotedAndUnquoted(
            String value, ValueShape shape, String expected) {
        // When
        String control = SqliContextAnalyzer.controlValue(value, shape);
        // Then
        assertThat(control, is(equalTo(expected)));
    }
}
