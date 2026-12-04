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

import com.fasterxml.jackson.core.io.JsonStringEncoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Masks the credentials in what is sent to the LLM, replacing them with their placeholder tokens.
 * The diagnostics record what was sent and received as it is, so they are not masked.
 *
 * <p>The username is replaced where the page shows it (for example, in the page's text, after an
 * identifier-first login step, or once logged in, or in the query of its URL), ignoring the case,
 * also JSON escaped and URL encoded, but only if not part of a longer word (for example, the
 * username {@code user} in {@code username}), to keep the text readable. Only the ends of the
 * username that are word characters need a boundary, so a username that starts or ends with a
 * symbol is replaced even if next to a word character. The placeholders already in the text are
 * kept as they are, unless they are (or start) the username, which is always replaced.
 *
 * <p>The password is replaced only if it is the whole value of a field, that is, the value typed in
 * read back from the page. It is not replaced in other texts, as it is only shown elsewhere by
 * insecure apps, which should be alerted on instead, and replacing it there would also replace
 * unrelated text, for example, the labels of a password that is a common word.
 *
 * <p>The regex is built once, for the credentials of an authentication, as the texts of each turn
 * are masked with it.
 */
final class CredentialMask {

    private final String password;
    private final List<MaskAlternative> alternatives;
    private final Pattern pattern;

    /**
     * Constructs a {@code CredentialMask} for the given credentials.
     *
     * @param username the username, might be {@code null} or empty, if none.
     * @param password the password, might be {@code null} or empty, if none.
     */
    CredentialMask(String username, String password) {
        this.password = password;
        if (username == null || username.isEmpty()) {
            alternatives = List.of();
            pattern = null;
            return;
        }
        List<MaskAlternative> alternatives = new ArrayList<>();
        Stream.concat(
                        Stream.of(
                                username,
                                new String(
                                        JsonStringEncoder.getInstance().quoteAsString(username))),
                        urlEncodedForms(username))
                .distinct()
                .forEach(
                        v ->
                                alternatives.add(
                                        new MaskAlternative(
                                                v, AiAuthTurnPayload.USERNAME_PLACEHOLDER)));
        // The placeholders are kept as they are.
        Stream.of(AiAuthTurnPayload.USERNAME_PLACEHOLDER, AiAuthTurnPayload.PASSWORD_PLACEHOLDER)
                .forEach(p -> alternatives.add(new MaskAlternative(p, p)));
        // Longest first, the username before the placeholders if the same length (the sort is
        // stable), so a username that is (or starts with) a placeholder is not kept as if it was
        // one.
        alternatives.sort(
                Comparator.comparingInt((MaskAlternative a) -> a.value().length()).reversed());

        this.alternatives = List.copyOf(alternatives);
        pattern =
                Pattern.compile(
                        alternatives.stream()
                                .map(MaskAlternative::regex)
                                .collect(Collectors.joining("|")),
                        Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
    }

    /**
     * Masks the username in the given text.
     *
     * @param text the text, might be {@code null}.
     * @return the text with the username replaced with its placeholder, {@code null} if the text is
     *     {@code null}.
     */
    String mask(String text) {
        if (text == null || pattern == null) {
            return text;
        }
        return pattern.matcher(text)
                .replaceAll(
                        match ->
                                Matcher.quoteReplacement(
                                        alternatives.get(matchedGroup(match) - 1).placeholder()));
    }

    /**
     * Masks the username in the query and the fragment of the given URL, where the page might echo
     * it (for example, {@code login_hint=}). The path is kept as it is, as a username that is a
     * common word (for example, {@code admin}) is likely to also be part of the path, which the LLM
     * needs as it is.
     *
     * @param url the URL, might be {@code null}.
     * @return the URL with the username replaced in its query and fragment, {@code null} if the URL
     *     is {@code null}.
     */
    String maskUrl(String url) {
        if (url == null) {
            return null;
        }
        int start = url.indexOf('?');
        int fragment = url.indexOf('#');
        if (start == -1 || (fragment != -1 && fragment < start)) {
            start = fragment;
        }
        return start == -1 ? url : url.substring(0, start) + mask(url.substring(start));
    }

    /**
     * Masks the credentials in the given value of a field: the password if it is the whole value,
     * otherwise the username, as in {@link #mask(String)}.
     *
     * @param value the value, might be {@code null}.
     * @return the masked value, {@code null} if the value is {@code null}.
     */
    String maskValue(String value) {
        if (value != null && !value.isEmpty() && value.equals(password)) {
            return AiAuthTurnPayload.PASSWORD_PLACEHOLDER;
        }
        return mask(value);
    }

    /** A text to replace with the placeholder when masking, as a whole word. */
    private record MaskAlternative(String value, String placeholder) {

        private static final String WORD_CHAR = "[\\p{L}\\p{N}_]";

        /** Gets the regex, in a group, that matches the value. */
        String regex() {
            return "("
                    + (isWordChar(value.charAt(0)) ? "(?<!" + WORD_CHAR + ")" : "")
                    + Pattern.quote(value)
                    + (isWordChar(value.charAt(value.length() - 1)) ? "(?!" + WORD_CHAR + ")" : "")
                    + ")";
        }

        private static boolean isWordChar(char c) {
            return Character.isLetterOrDigit(c) || c == '_';
        }
    }

    /**
     * Gets the forms of the given value when URL encoded, for example, in the query or path of the
     * page's URL: as in a form (spaces as {@code +}), with spaces as {@code %20}, and as encoded by
     * JavaScript's {@code encodeURIComponent}, which keeps {@code ~!'()*} as they are. The case of
     * the hex digits does not matter, as the username is masked in any case.
     */
    private static Stream<String> urlEncodedForms(String value) {
        String form = URLEncoder.encode(value, StandardCharsets.UTF_8);
        String spaces = form.replace("+", "%20");
        String component =
                spaces.replace("%7E", "~")
                        .replace("%21", "!")
                        .replace("%27", "'")
                        .replace("%28", "(")
                        .replace("%29", ")");
        return Stream.of(form, spaces, component);
    }

    private static int matchedGroup(MatchResult match) {
        for (int i = 1; i <= match.groupCount(); i++) {
            if (match.group(i) != null) {
                return i;
            }
        }
        throw new IllegalStateException("No group matched.");
    }
}
