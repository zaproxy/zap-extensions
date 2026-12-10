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

import static org.hamcrest.CoreMatchers.equalTo;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.MatcherAssert.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.zaproxy.addon.dev.TokenAuthDirectory;

/** Checks the Automation Framework plans match the test app. */
class PostmanPlansUnitTest {

    private static final String PLANS_DIR =
            "src/main/zapHomeFiles/integration-tests/postman/plans/";
    private static final String APP_URL = "http://localhost:9091/postman/simple-auth/";

    @ParameterizedTest
    @ValueSource(strings = {"postman-user", "postman-no-user"})
    void shouldUseTheTestAppContext(String name) throws Exception {
        // Given
        JsonNode context = readPlan(name).at("/env/contexts/0");
        // When / Then
        assertThat(context.at("/urls/0").asText(), is(equalTo(APP_URL)));
        assertThat(context.at("/includePaths/0").asText(), is(equalTo(APP_URL + ".*")));
        assertThat(
                context.at("/authentication/parameters/loginRequestUrl").asText(),
                is(equalTo(APP_URL + TokenAuthDirectory.LOGIN_PAGE)));
        assertThat(
                context.at("/authentication/verification/pollUrl").asText(),
                is(equalTo(APP_URL + TokenAuthDirectory.USER_PAGE)));
        assertThat(context.at("/users/0/name").asText(), is(equalTo("test")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"postman-user", "postman-no-user"})
    void shouldSetUserOnlyInUserPlans(String name) throws Exception {
        // Given
        JsonNode job = readPlan(name).at("/jobs/0");
        // When
        String user = job.at("/parameters/user").asText();
        // Then
        assertThat(job.at("/type").asText(), is(equalTo("postman")));
        assertThat(user, is(equalTo(name.endsWith("-no-user") ? "" : "test")));
    }

    @ParameterizedTest
    @ValueSource(strings = {"postman-user", "postman-no-user"})
    void shouldCheckTheAccessCounts(String name) throws Exception {
        // Given
        JsonNode job = readPlan(name).at("/jobs/1");
        // When
        JsonNode test = job.at("/tests/0");
        // Then
        String countsUrl = APP_URL + TokenAuthDirectory.COUNTS_PAGE;
        assertThat(job.at("/type").asText(), is(equalTo("requestor")));
        assertThat(job.at("/requests/0/url").asText(), is(equalTo(countsUrl)));
        assertThat(test.at("/type").asText(), is(equalTo("url")));
        assertThat(test.at("/url").asText(), is(equalTo(countsUrl)));
        assertThat(
                test.at("/responseBodyRegex").asText(),
                is(equalTo(name.endsWith("-no-user") ? NO_USER_REGEX : USER_REGEX)));
    }

    private static final String USER_REGEX =
            "\\Q{\"authorised\":\\E[1-9]\\d*\\Q,\"unauthorised\":0}\\E";
    private static final String NO_USER_REGEX =
            "\\Q{\"authorised\":0,\"unauthorised\":\\E[1-9]\\d*\\Q}\\E";

    private static JsonNode readPlan(String name) throws Exception {
        return new YAMLMapper().readTree(Files.readString(Path.of(PLANS_DIR, name + ".yaml")));
    }
}
