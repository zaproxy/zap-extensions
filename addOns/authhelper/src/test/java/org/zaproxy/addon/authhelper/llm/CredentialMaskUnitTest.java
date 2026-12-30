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
    void shouldReplaceUsernameButNotPasswordWithPlaceholder() {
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
                                        + PASSWORD)));
    }

    @Test
    void shouldNotReplacePasswordThatIsCommonWord() {
        String masked = new CredentialMask("admin", "password").mask("Password: password");

        assertThat(masked, is(equalTo("Password: password")));
    }

    @Test
    void shouldNotChangeTextIfCredentialsEmptyOrNull() {
        assertThat(new CredentialMask("", null).mask("some text"), is(equalTo("some text")));
    }

    @Test
    void shouldKeepPlaceholdersThatContainUsername() {
        String text = "user " + AiAuthTurnPayload.USERNAME_PLACEHOLDER + " " + "username";

        String masked = new CredentialMask("user", "pass").mask(text);

        assertThat(masked, is(equalTo("{{username}} {{username}} username")));
    }

    @Test
    void shouldNotReplaceUsernameThatIsPartOfLongerWords() {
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
    void shouldReplaceUsernameThatStartsOrEndsWithSymbolsNextToWordChars() {
        String masked = new CredentialMask("#pass#", "!Secret").mask("pw!Secret x#pass#y");

        assertThat(masked, is(equalTo("pw!Secret x{{username}}y")));
    }

    @Test
    void shouldReplaceUsernameThatIsTheOtherPlaceholder() {
        String masked =
                new CredentialMask(AiAuthTurnPayload.PASSWORD_PLACEHOLDER, "pass")
                        .mask("u " + AiAuthTurnPayload.PASSWORD_PLACEHOLDER + " end");

        assertThat(masked, is(equalTo("u " + AiAuthTurnPayload.USERNAME_PLACEHOLDER + " end")));
    }

    @Test
    void shouldReplaceUsernameThatStartsWithPlaceholder() {
        String masked =
                new CredentialMask(AiAuthTurnPayload.PASSWORD_PLACEHOLDER + "x", "pass")
                        .mask("u " + AiAuthTurnPayload.PASSWORD_PLACEHOLDER + "x end");

        assertThat(masked, is(equalTo("u " + AiAuthTurnPayload.USERNAME_PLACEHOLDER + " end")));
    }

    @Test
    void shouldReplaceJsonEscapedUsername() {
        String masked =
                new CredentialMask("CORP\\alice", "secret")
                        .mask("{\"text\": \"Logged in as CORP\\\\alice\"}");

        assertThat(masked, is(equalTo("{\"text\": \"Logged in as {{username}}\"}")));
    }

    @Test
    void shouldReplaceUsernameInAnyCase() {
        String masked = new CredentialMask("admin", "s3cret").mask("Welcome ADMIN, pw S3CRET");

        assertThat(masked, is(equalTo("Welcome {{username}}, pw S3CRET")));
    }

    @Test
    void shouldReplaceUsernameWithRegexCharacters() {
        String masked = new CredentialMask("a.b+c", "$1\\E(x").mask("u a.b+c pw $1\\E(x");

        assertThat(masked, is(equalTo("u {{username}} pw $1\\E(x")));
    }

    @Test
    void shouldReplaceUrlEncodedUsername() {
        String masked =
                new CredentialMask("a l(x)@ice", "p@ss")
                        .mask(
                                "https://example.com/?p=a+l%28x%29%40ice&q=a%20l%28x%29%40ice"
                                        + "&r=a%20l(x)%40ice&s=A%20L(X)%40ICE&t=p%40ss");

        assertThat(
                masked,
                is(
                        equalTo(
                                "https://example.com/?p={{username}}&q={{username}}"
                                        + "&r={{username}}&s={{username}}&t=p%40ss")));
    }

    @Test
    void shouldReplaceUsernameOnlyInQueryAndFragmentOfUrl() {
        CredentialMask mask = new CredentialMask("admin", "secret");

        assertThat(
                mask.maskUrl("https://example.com/admin/login?user=admin#admin"),
                is(equalTo("https://example.com/admin/login?user={{username}}#{{username}}")));
        assertThat(
                mask.maskUrl("https://example.com/admin#user=admin?x"),
                is(equalTo("https://example.com/admin#user={{username}}?x")));
        assertThat(
                mask.maskUrl("https://example.com/admin/login"),
                is(equalTo("https://example.com/admin/login")));
        assertThat(mask.maskUrl(null), is(nullValue()));
    }

    @Test
    void shouldMaskValueThatIsPassword() {
        assertThat(
                new CredentialMask(USERNAME, PASSWORD).maskValue(PASSWORD),
                is(equalTo(AiAuthTurnPayload.PASSWORD_PLACEHOLDER)));
    }

    @Test
    void shouldMaskUsernameButNotPasswordInPartOfValue() {
        assertThat(
                new CredentialMask(USERNAME, PASSWORD)
                        .maskValue(USERNAME + " " + PASSWORD.toUpperCase()),
                is(equalTo(AiAuthTurnPayload.USERNAME_PLACEHOLDER + " " + PASSWORD.toUpperCase())));
    }

    @Test
    void shouldReturnNullForNullText() {
        CredentialMask mask = new CredentialMask(USERNAME, PASSWORD);
        assertThat(mask.mask(null), is(nullValue()));
        assertThat(mask.maskValue(null), is(nullValue()));
    }
}
