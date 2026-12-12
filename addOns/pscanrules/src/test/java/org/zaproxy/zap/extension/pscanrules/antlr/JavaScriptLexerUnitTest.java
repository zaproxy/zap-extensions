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
package org.zaproxy.zap.extension.pscanrules.antlr;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.params.provider.Arguments.arguments;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;
import org.antlr.v4.runtime.CharStreams;
import org.antlr.v4.runtime.Lexer;
import org.antlr.v4.runtime.Token;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class JavaScriptLexerUnitTest {

    @Test
    void shouldCacheDefaultModeStartState() {
        // A predicate at the start of a default-mode alternative prevents this cache from
        // being populated, rebuilding the ATN start closure for ordinary tokens. Check the
        // mechanism rather than asserting a machine-dependent elapsed-time threshold.
        JavaScriptLexer lexer = new JavaScriptLexer(CharStreams.fromString("let value = 1;"));

        lexer.nextToken();

        assertNotNull(lexer.getInterpreter().decisionToDFA[Lexer.DEFAULT_MODE].s0);
    }

    @ParameterizedTest
    @MethodSource("commentCases")
    void shouldRetainCommentExtraction(String script, List<String> expectedComments) {
        JavaScriptLexer lexer = new JavaScriptLexer(CharStreams.fromString(script));
        List<String> comments = new ArrayList<>();
        Token token;

        do {
            token = lexer.nextToken();
            if (token.getChannel() == Lexer.HIDDEN
                    && (token.getType() == JavaScriptLexer.MultiLineComment
                            || token.getType() == JavaScriptLexer.SingleLineComment
                            || token.getType() == JavaScriptLexer.HtmlComment)) {
                comments.add(token.getText());
            }
        } while (token.getType() != Token.EOF);

        assertEquals(expectedComments, comments);
    }

    static Stream<Arguments> commentCases() {
        return Stream.of(
                arguments(
                        "const a = '// ADMIN'; const b = \"/* DEBUG */\"; /* FIXME */",
                        List.of("/* FIXME */")),
                arguments("const pattern = /\\/\\* TODO \\*\\//; // FIXME", List.of("// FIXME")),
                arguments(
                        "const value = `// ADMIN ${1 /* TODO */} /* DEBUG */`; // FIXME",
                        List.of("/* TODO */", "// FIXME")),
                arguments(
                        "const value = `outer ${ {a: `inner ${1 /* TODO */}`}.a } tail`; /* FIXME */",
                        List.of("/* TODO */", "/* FIXME */")),
                arguments(
                        "#!/usr/bin/env node\nconst value = 1; // TODO\n/* FIXME */",
                        List.of("// TODO", "/* FIXME */")),
                arguments(
                        "function f() { 'use strict'; return {a: 12 / 3 / 2}; } // TODO",
                        List.of("// TODO")),
                arguments("<!-- TODO -->\nconst value = 1;", List.of("<!-- TODO -->")));
    }

    @Test
    void shouldRecogniseHashBangAtStart() {
        JavaScriptLexer lexer =
                new JavaScriptLexer(CharStreams.fromString("#!/usr/bin/env node\nlet value = 1;"));

        assertEquals(JavaScriptLexer.HashBangLine, lexer.nextToken().getType());
    }

    @Test
    void shouldNotRecogniseHashBangAfterCode() {
        JavaScriptLexer lexer = new JavaScriptLexer(CharStreams.fromString("let value = 1;\n#!x"));
        boolean hashBang = false;
        Token token;

        do {
            token = lexer.nextToken();
            hashBang |= token.getType() == JavaScriptLexer.HashBangLine;
        } while (token.getType() != Token.EOF);

        assertFalse(hashBang);
    }
}
