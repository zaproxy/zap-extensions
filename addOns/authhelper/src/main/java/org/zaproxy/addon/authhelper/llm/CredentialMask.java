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
 * Masks the credentials, replacing any real credential value in a text with its placeholder token,
 * ignoring the case, so that they are never sent to the LLM, nor recorded in the diagnostics. The
 * JSON escaped values are also replaced, and the placeholders already in the text are kept as they
 * are, unless they are (or start) a credential, which is always replaced. The password is replaced
 * wherever it is, even if part of a longer word, while the username is replaced only if not part of
 * a longer word (for example, the username {@code user} in {@code username}), to keep the text
 * readable. Only the ends of the username that are word characters need a boundary, so a username
 * that starts or ends with a symbol is replaced even if next to a word character.
 *
 * <p>The regex is built once, for the credentials of an authentication, as the texts of each turn
 * are masked with it.
 */
final class CredentialMask {

    private final List<MaskAlternative> alternatives;
    private final Pattern pattern;

    /**
     * Constructs a {@code CredentialMask} for the given credentials.
     *
     * @param username the username, might be {@code null} or empty, if none.
     * @param password the password, might be {@code null} or empty, if none.
     */
    CredentialMask(String username, String password) {
        List<MaskAlternative> alternatives = new ArrayList<>();
        addCredentialAlternatives(
                alternatives, password, false, AiAuthTurnPayload.PASSWORD_PLACEHOLDER);
        addCredentialAlternatives(
                alternatives, username, true, AiAuthTurnPayload.USERNAME_PLACEHOLDER);
        if (alternatives.isEmpty()) {
            this.alternatives = List.of();
            pattern = null;
            return;
        }
        // The placeholders are kept as they are.
        Stream.of(AiAuthTurnPayload.USERNAME_PLACEHOLDER, AiAuthTurnPayload.PASSWORD_PLACEHOLDER)
                .forEach(p -> alternatives.add(new MaskAlternative(p, false, p)));
        // Longest first, the credentials before the placeholders if the same length (the sort is
        // stable), so a password that contains the username is fully replaced and a credential
        // that is (or starts with) a placeholder is not kept as if it was one.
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
     * Masks the credentials in the given text.
     *
     * @param text the text, might be {@code null}.
     * @return the text with the credentials replaced with their placeholders, {@code null} if the
     *     text is {@code null}.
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
     * A text to replace with the placeholder when masking the credentials, as a whole word or
     * wherever it is.
     */
    private record MaskAlternative(String value, boolean wholeWord, String placeholder) {

        private static final String WORD_CHAR = "[\\p{L}\\p{N}_]";

        /** Gets the regex, in a group, that matches the value. */
        String regex() {
            return "("
                    + (wholeWord && isWordChar(value.charAt(0)) ? "(?<!" + WORD_CHAR + ")" : "")
                    + Pattern.quote(value)
                    + (wholeWord && isWordChar(value.charAt(value.length() - 1))
                            ? "(?!" + WORD_CHAR + ")"
                            : "")
                    + ")";
        }

        private static boolean isWordChar(char c) {
            return Character.isLetterOrDigit(c) || c == '_';
        }
    }

    private static void addCredentialAlternatives(
            List<MaskAlternative> alternatives,
            String value,
            boolean wholeWord,
            String placeholder) {
        if (value == null || value.isEmpty()) {
            return;
        }
        Stream.concat(
                        Stream.of(
                                value,
                                new String(JsonStringEncoder.getInstance().quoteAsString(value))),
                        urlEncodedForms(value))
                .distinct()
                .forEach(v -> alternatives.add(new MaskAlternative(v, wholeWord, placeholder)));
    }

    /**
     * Gets the forms of the given value when URL encoded, for example, in the query or path of the
     * page's URL: as in a form (spaces as {@code +}), with spaces as {@code %20}, and as encoded by
     * JavaScript's {@code encodeURIComponent}, which keeps {@code ~!'()*} as they are. The case of
     * the hex digits does not matter, as the credentials are masked in any case.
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
