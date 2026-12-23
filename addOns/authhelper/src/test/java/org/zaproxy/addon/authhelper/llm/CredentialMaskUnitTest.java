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
package org.zaproxy.addon.authhelper.llm;

import static org.hamcrest.CoreMatchers.equalTo;
import static org.hamcrest.CoreMatchers.is;
import static org.hamcrest.CoreMatchers.nullValue;
import static org.hamcrest.MatcherAssert.assertThat;

import org.junit.jupiter.api.Test;

/** Unit test for {@link CredentialMask}. */
class CredentialMaskUnitTest {

    private static final String USERNAME = "realUser";
    private static final String PASSWORD = "realS3cret";

    @Test
    void shouldReplaceRealCredentialsWithPlaceholders() {
        String masked =
                new CredentialMask(USERNAME, PASSWORD)
                        .mask("user " + USERNAME + " pass " + PASSWORD);

        assertThat(
                masked,
                is(
                        equalTo(
                                "user "
                                        + AiAuthTurnPayload.USERNAME_PLACEHOLDER
                                        + " pass "
                                        + AiAuthTurnPayload.PASSWORD_PLACEHOLDER)));
    }

    @Test
    void shouldNotChangeTextIfCredentialsEmptyOrNull() {
        assertThat(new CredentialMask("", null).mask("some text"), is(equalTo("some text")));
    }

    @Test
    void shouldKeepPlaceholdersThatContainCredentials() {
        String text = "user " + AiAuthTurnPayload.USERNAME_PLACEHOLDER + " " + "username";

        String masked = new CredentialMask("user", "pass").mask(text);

        assertThat(masked, is(equalTo("{{username}} {{username}} username")));
    }

    @Test
    void shouldNotReplaceCredentialsThatArePartOfLongerWords() {
        String masked =
                new CredentialMask("admin", "secret")
                        .mask("{\"username\": \"admin\"} /administrator xadmin admin_1 admin.");

        assertThat(
                masked,
                is(
                        equalTo(
                                "{\"username\": \"{{username}}\"} /administrator xadmin"
                                        + " admin_1 {{username}}.")));
    }

    @Test
    void shouldReplaceCredentialsThatStartOrEndWithSymbolsNextToWordChars() {
        String masked = new CredentialMask("#pass#", "!Secret").mask("pw!Secret x#pass#y");

        assertThat(masked, is(equalTo("pw{{password}} x{{username}}y")));
    }

    @Test
    void shouldReplaceCredentialThatIsTheOtherPlaceholder() {
        String masked =
                new CredentialMask("user", AiAuthTurnPayload.USERNAME_PLACEHOLDER)
                        .mask("pw " + AiAuthTurnPayload.USERNAME_PLACEHOLDER + " end");

        assertThat(masked, is(equalTo("pw " + AiAuthTurnPayload.PASSWORD_PLACEHOLDER + " end")));
    }

    @Test
    void shouldReplaceCredentialThatStartsWithPlaceholder() {
        String masked =
                new CredentialMask("user", AiAuthTurnPayload.USERNAME_PLACEHOLDER + "x")
                        .mask("pw " + AiAuthTurnPayload.USERNAME_PLACEHOLDER + "x end");

        assertThat(masked, is(equalTo("pw " + AiAuthTurnPayload.PASSWORD_PLACEHOLDER + " end")));
    }

    @Test
    void shouldReplaceJsonEscapedCredentials() {
        String masked =
                new CredentialMask("CORP\\alice", "pa\"ss\"")
                        .mask("{\"text\": \"Logged in as CORP\\\\alice, pa\\\"ss\\\"\"}");

        assertThat(masked, is(equalTo("{\"text\": \"Logged in as {{username}}, {{password}}\"}")));
    }

    @Test
    void shouldPreferLongerCredential() {
        String masked = new CredentialMask("admin", "adminpass").mask("adminpass admin");

        assertThat(masked, is(equalTo("{{password}} {{username}}")));
    }

    @Test
    void shouldReplaceCredentialsInAnyCase() {
        String masked = new CredentialMask("admin", "s3cret").mask("Welcome ADMIN, pw S3CRET");

        assertThat(masked, is(equalTo("Welcome {{username}}, pw {{password}}")));
    }

    @Test
    void shouldReplacePasswordThatIsPartOfLongerWords() {
        String masked = new CredentialMask("admin", "S3cret1").mask("xS3cret1y S3cret1_ 1S3cret1");

        assertThat(masked, is(equalTo("x{{password}}y {{password}}_ 1{{password}}")));
    }

    @Test
    void shouldReplaceCredentialsWithRegexCharacters() {
        String masked = new CredentialMask("a.b+c", "$1\\E(x").mask("u a.b+c pw $1\\E(x");

        assertThat(masked, is(equalTo("u {{username}} pw {{password}}")));
    }

    @Test
    void shouldReplaceUrlEncodedCredentials() {
        String masked =
                new CredentialMask("al@ice", "p@ss w(rd)")
                        .mask(
                                "https://example.com/u/al%40ice?p=p%40ss+w%28rd%29&q=p%40ss%20w%28rd%29"
                                        + "&r=p%40ss%20w(rd)&s=P%40SS%20W(RD)");

        assertThat(
                masked,
                is(
                        equalTo(
                                "https://example.com/u/{{username}}?p={{password}}"
                                        + "&q={{password}}&r={{password}}&s={{password}}")));
    }

    @Test
    void shouldReturnNullForNullText() {
        assertThat(new CredentialMask(USERNAME, PASSWORD).mask(null), is(nullValue()));
    }
}
